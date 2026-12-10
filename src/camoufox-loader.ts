/**
 * Loads the camoufox launcher with its install dir pointed at camoupi's own cache.
 *
 * camoufox@0.5.9 computes INSTALL_DIR once, at import, from XDG_CACHE_HOME, and on
 * first launch it *deletes* that directory if it holds a non-versioned layout. The
 * default (~/.cache/camoufox) may hold another tool's browser (e.g. a flat
 * camoufox-js install), so we redirect it for the duration of the import only.
 */
import { homedir } from "node:os";
import { join } from "node:path";

export const CAMOUPI_CACHE_HOME = process.env.CAMOUPI_CACHE_HOME ?? join(homedir(), ".cache", "camoupi");

type CamoufoxModule = typeof import("camoufox");
let mod: Promise<CamoufoxModule> | undefined;

export function loadCamoufox(): Promise<CamoufoxModule> {
	mod ??= (async () => {
		const prev = process.env.XDG_CACHE_HOME;
		process.env.XDG_CACHE_HOME = CAMOUPI_CACHE_HOME;
		process.env.CAMOUFOX_TELEMETRY = "0";
		try {
			return await import("camoufox");
		} finally {
			if (prev === undefined) delete process.env.XDG_CACHE_HOME;
			else process.env.XDG_CACHE_HOME = prev;
		}
	})();
	return mod;
}
