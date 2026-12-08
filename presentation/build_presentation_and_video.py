"""Build Codegeist PDF deck, Playwright Workbench screenshots, and MP4 walkthrough."""

from __future__ import annotations

import functools
import http.server
import pathlib
import socketserver
import subprocess
import threading
import time

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRES = ROOT / "presentation"
FRAMES = PRES / "frames"
DOCS = ROOT / "docs"
PDF_OUT = PRES / "Codegeist_Agentic_Ops_Forge.pdf"
MP4_OUT = PRES / "demo_walkthrough.mp4"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


def render_assets() -> list[tuple[pathlib.Path, int]]:
  FRAMES.mkdir(parents=True, exist_ok=True)
  subprocess.run(
      [
          CHROME,
          "--headless=new",
          "--disable-gpu",
          "--no-pdf-header-footer",
          f"--print-to-pdf={PDF_OUT}",
          (PRES / "slides.html").as_uri(),
      ],
      check=True,
  )

  handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(DOCS))
  srv = socketserver.TCPServer(("127.0.0.1", 0), handler)
  port = srv.server_address[1]
  threading.Thread(target=srv.serve_forever, daemon=True).start()

  storyboard: list[tuple[pathlib.Path, int]] = []
  try:
    with sync_playwright() as p:
      browser = p.chromium.launch(headless=True, executable_path=CHROME)
      page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)

      # Slides 1..7 at 1280x720 scaled cleanly
      page.set_viewport_size({"width": 1280, "height": 720})
      page.goto((PRES / "slides.html").as_uri(), wait_until="load")
      slides = page.locator("section.slide")
      for idx in range(slides.count()):
        out = FRAMES / f"slide_{idx + 1:02d}.png"
        slides.nth(idx).screenshot(path=str(out))
        storyboard.append((out, 7 if idx in (0, 2, 3, 5) else 6))

      # Live Interactive Workbench captures (all 3 realistic DevSecOps workflows)
      page.set_viewport_size({"width": 1440, "height": 900})
      page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle")
      page.wait_for_selector("#ui-cicd .rows", timeout=10000)
      time.sleep(0.3)
      wb_cicd = FRAMES / "wb_cicd_kev.png"
      page.screenshot(path=str(wb_cicd))

      page.click("#preset-secret")
      time.sleep(0.3)
      wb_secret = FRAMES / "wb_secret_block.png"
      page.screenshot(path=str(wb_secret))

      page.click("#preset-cicd")
      time.sleep(0.3)
      page.click("#ui-approve")
      time.sleep(0.3)
      page.click("#ui-draft-pm")
      time.sleep(0.3)
      wb_approved = FRAMES / "wb_approved_pm.png"
      page.screenshot(path=str(wb_approved))

      browser.close()
  finally:
    srv.shutdown()
    srv.server_close()

  return storyboard[:5] + [(wb_cicd, 7), (wb_secret, 6), (wb_approved, 7)] + storyboard[5:]


def encode_mp4(plan: list[tuple[pathlib.Path, int]]) -> None:
  concat_file = FRAMES / "ffmpeg_inputs.txt"
  lines: list[str] = []
  for img_path, sec in plan:
    escaped = str(img_path).replace("\\", "/")
    lines.append(f"file '{escaped}'")
    lines.append(f"duration {sec}")
  lines.append(f"file '{str(plan[-1][0]).replace(chr(92), '/')}'")
  concat_file.write_text("\n".join(lines), encoding="utf-8")

  subprocess.run(
      [
          "ffmpeg",
          "-y",
          "-f",
          "concat",
          "-safe",
          "0",
          "-i",
          str(concat_file),
          "-vf",
          "fps=30,scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,format=yuv420p",
          "-c:v",
          "libx264",
          "-crf",
          "18",
          "-movflags",
          "+faststart",
          str(MP4_OUT),
      ],
      check=True,
  )


def main() -> None:
  plan = render_assets()
  encode_mp4(plan)
  print("PDF:", PDF_OUT, PDF_OUT.stat().st_size, "bytes")
  print("MP4:", MP4_OUT, MP4_OUT.stat().st_size, "bytes")


if __name__ == "__main__":
  main()
