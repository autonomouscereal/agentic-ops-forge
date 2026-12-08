/**
 * Build the Custom UI issue panel into static/issue-panel/build, the directory that
 * manifest.yml declares as resource "main". esbuild bundles @forge/bridge into a single
 * panel.js so index.html loads only same-directory files, as the Forge CSP requires.
 * Run `npm run build` before `forge deploy` or `forge tunnel`.
 */

import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { build } from "esbuild";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const PANEL_SOURCE_DIR = path.join(rootDir, "static", "issue-panel");
export const PANEL_BUILD_DIR = path.join(PANEL_SOURCE_DIR, "build");
export const PANEL_STATIC_FILES = ["index.html", "panel.css"];
export const PANEL_BUNDLE = "panel.js";

export async function buildIssuePanel({ outDir = PANEL_BUILD_DIR, minify = true } = {}) {
  await fs.mkdir(outDir, { recursive: true });
  await build({
    entryPoints: [path.join(PANEL_SOURCE_DIR, "src", "main.js")],
    outfile: path.join(outDir, PANEL_BUNDLE),
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["es2020"],
    minify,
    legalComments: "eof",
    logLevel: "warning",
  });
  for (const file of PANEL_STATIC_FILES) {
    await fs.copyFile(path.join(PANEL_SOURCE_DIR, file), path.join(outDir, file));
  }
  return { outDir, files: [...PANEL_STATIC_FILES, PANEL_BUNDLE] };
}

export async function buildDemoBundle({
  outFile = path.join(rootDir, "docs", "demo-bundle.js"),
  minify = true,
} = {}) {
  await fs.mkdir(path.dirname(outFile), { recursive: true });
  await build({
    entryPoints: [path.join(rootDir, "scripts", "demo-entry.js")],
    outfile: outFile,
    bundle: true,
    format: "iife",
    platform: "browser",
    target: ["es2020"],
    external: ["@forge/api"],
    minify,
    logLevel: "warning",
  });
  return { outFile };
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  const { outDir, files } = await buildIssuePanel();
  const { outFile } = await buildDemoBundle();
  console.log(`Built ${files.join(", ")} into ${path.relative(rootDir, outDir)} and ${path.relative(rootDir, outFile)}`);
}
