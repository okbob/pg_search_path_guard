/*-------------------------------------------------------------------------
 *
 * pg_search_path_guard
 *		protection against unsafe search_path setting
 *
 * Author:	Pavel Stehule
 * Postcardware licence @2026
 *
 * IDENTIFICATION
 *	  pg_search_path_guard.c
 *
 *-------------------------------------------------------------------------
 */

#include "postgres.h"
#include "parser/analyze.h"

#include "catalog/namespace.h"
#include "catalog/pg_namespace.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/guc_tables.h"
#include "utils/memutils.h"
#include "utils/varlena.h"

#ifdef PG_MODULE_MAGIC_EXT

PG_MODULE_MAGIC_EXT(
					.name = "pg_search_path_guard",
					.version = "1.0.0"
);

#else

PG_MODULE_MAGIC;

#endif

static post_parse_analyze_hook_type prev_post_parse_analyze_hook = NULL;
static GucStringAssignHook prev_assign_hook_search_path = NULL;

static MemoryContext persist_cxt = NULL;
static char *last_search_path = NULL;

/*
 * Check current search_path (already preparsed) after any query parse_analyze
 * stage. When pg_catalog is explicit, and it is not first in list, raises
 * an exception. This disallow to execute any query with possibly riskly
 * environment. It doesn't check utility commands (SET), so bad search_path
 * can be changed back to safe.
 */
#if PG_VERSION_NUM >= 190000

static void
my_post_parse_analyze(ParseState *pstate, Query *query, const JumbleState *jstate)

#else

static void
my_post_parse_analyze(ParseState *pstate, Query *query, JumbleState *jstate)

#endif

{
	SearchPathMatcher *sp;

	/* call previous hook */
	if (prev_post_parse_analyze_hook)
		prev_post_parse_analyze_hook(pstate, query, jstate);

	sp = GetSearchPathMatcher(CurrentMemoryContext);

	if (query->commandType == CMD_UTILITY)
		return;

	if (!sp->addCatalog)
	{
		if (linitial_oid(sp->schemas) != PG_CATALOG_NAMESPACE)
			ereport(ERROR,
					(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
					 errmsg("insecure \"search_path\" setting detected"),
					 errhint("The \"pg_catalog\" is not the first entry in \"search_path\".")));
	}
}

/*
 * Extra warning when search_path is changed. Using find_api is hack.
 * It should to stop work in future releases (maybe). Using fmgr API
 * can be cleaner, but what I know, the fmgr API is broken on Supabase.
 *
 * This is called in any environment change. By usage parse_analyze hook
 * or fmgr hook we can execute check only in SET search_path or SELECT
 * set_config time, that can have less overhead.
 *
 * inside assign hook, the newval is not fully assigned, and then we
 * cannot to use GetSearchPatchMatcher to get preparsed (cached)
 * search_path. So we need to parse string there. We can cache last string
 * and last result to minimalize a overhead of this hook.
 */
static void
my_assign_hook_search_path(const char *newval, void *extra)
{
	char	   *search_path;
	List	   *namelist;
	ListCell   *lc;
	int			catalog_namespace_pos = -1;
	int			current_pos = 1;

	if (prev_assign_hook_search_path)
		prev_assign_hook_search_path(newval, extra);

	/*
	 * inside assign hook, the newval is not assigned yet, so GetSearchPathMatcher
	 * still returns previous value, and then it cannot be used.
	 */
	if (!persist_cxt)
	{
		persist_cxt = AllocSetContextCreate(TopMemoryContext,
											"pg_search_path_guard - persist context",
											ALLOCSET_DEFAULT_MINSIZE,
											ALLOCSET_DEFAULT_INITSIZE,
											ALLOCSET_DEFAULT_MAXSIZE);
	}

	if (last_search_path)
	{
		/* don't repeat a check and warning for same search_path */
		if (strcmp(last_search_path, newval) == 0)
			return;

		/* different search_path, release cache */
		pfree(last_search_path);
		last_search_path = NULL;
	}

	last_search_path = MemoryContextStrdup(persist_cxt, newval);

	search_path = pstrdup(newval);
	if (!SplitIdentifierString(search_path, ',', &namelist))
		return;

	foreach(lc, namelist)
	{
		char	   *curname = (char *) lfirst(lc);

		if (strcmp(curname, "pg_catalog") == 0)
		{
			if (catalog_namespace_pos == -1)
				catalog_namespace_pos = current_pos;
		}

		current_pos += 1;
	}

	list_free(namelist);
	pfree(search_path);

	if (catalog_namespace_pos != -1 && catalog_namespace_pos != 1)
		ereport(WARNING,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("insecure \"search_path\" setting detected"),
				 errhint("The \"pg_catalog\" is not the first entry in \"search_path\".")));
}

void
_PG_init(void)
{
	struct config_generic *guc;

	prev_post_parse_analyze_hook = post_parse_analyze_hook;
	post_parse_analyze_hook = my_post_parse_analyze;

	guc = find_option("search_path", false, true, ERROR);

	Assert(guc->vartype == PGC_STRING);

#if PG_VERSION_NUM >= 190000

	prev_assign_hook_search_path = guc->_string.assign_hook;
	guc->_string.assign_hook = my_assign_hook_search_path;

#else

	prev_assign_hook_search_path = ((struct config_string *) guc)->assign_hook;
	((struct config_string *) guc)->assign_hook = my_assign_hook_search_path;

#endif

}
