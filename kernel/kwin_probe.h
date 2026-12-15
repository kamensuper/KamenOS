#pragma once
#include <stdbool.h>
/* Runs only the compiled-in diagnostic PE fixtures, never a path from disk. */
void kwin_probe_run(bool protections);
