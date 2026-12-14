// Locates the pinned original capjs-core and imports its internal modules.
// The package exports map hides them, so they are imported by file URL.
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const entry = createRequire(import.meta.url).resolve("capjs-core");
export const coreDir = entry.replace(/index\.js$/, "");
export const packageJsonPath = entry.replace(/src\/index\.js$/, "package.json");

export const importCore = (file) => import(pathToFileURL(coreDir + file).href);
