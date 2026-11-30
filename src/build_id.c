/* build_id.c — this library's build id (nmzp_build_id): nmzp_build_id.h is
 * written at every build by cmake/build_id.cmake (the git short SHA of the
 * source and the build date). */
#include "nmzp.h"
#include "nmzp_build_id.h"

const char *nmzp_build_id(void) { return NMZP_BUILD_ID; }
