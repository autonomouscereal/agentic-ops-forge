"""Build Codegeist PDF deck, Playwright Workbench screenshots, live Jira captures, TTS audio + VTT, and MP4 walkthrough."""

from __future__ import annotations

import functools
import http.server
import pathlib
import shutil
import socketserver
import subprocess
import threading
import time
import wave

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRES = ROOT / "presentation"
FRAMES = PRES / "frames"
DOCS = ROOT / "docs"
PDF_OUT = PRES / "Codegeist_Agentic_Ops_Forge.pdf"
MP4_OUT = PRES / "demo_walkthrough.mp4"
VTT_OUT = DOCS / "demo_walkthrough.vtt"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

NARRATIONS = {
    "slide_01.png": "Agentic Ops Governance for Atlassian Codegeist 2026 brings fail-closed DevSecOps triage, multi-scanner CI/CD gates, RACI intake routing, and human-in-the-loop approvals directly into Jira, JSM, and Rovo.",
    "slide_02.png": "Autonomous coding and operations agents create operational risk when scanner results lack exploitability triage, raw secrets paste into issue payloads, or production deploys execute without an explicit RACI sign-off.",
    "slide_03.png": "A single governed Node twenty-four Forge core backs the Custom UI issue panel, Rovo Agent actions, and rovo:mcp server, binding issue keys strictly from trusted Forge invocation context and scrubbing tokens fail-closed.",
    "slide_04.png": "The evaluate-cicd-gate action normalizes Semgrep, Trivy, OWASP ZAP, and Nuclei runs in one schema, handles ZAP exit code two properly, escalates CISA KEV exposures, and opens pending change gates automatically.",
    "slide_05.png": "route-service-intake flattens Atlassian Document Format text across Incidents, Changes, and Requests, while high-risk actions require explicit Approve or Reject decisions stored in Forge App Storage.",
    "jira-live-cicd-panel.jpg": "Here is the live production Forge panel running inside Jira Cloud on issue SEC-1, displaying real-time multi-scanner status, KEV findings, and RACI ownership cleanly inside the Jira issue sidebar.",
    "jira-live-approval-pending.jpg": "When an operator or agent initiates an elevated action, the Forge panel pauses cleanly in pending approval state until an authorized reviewer enters an explicit change justification.",
    "jira-live-gate-approved.jpg": "Once approved inside Jira Cloud, the gate transitions deterministically, recording the reviewer decision, UTC timestamp, and immutable audit trail in Forge storage.",
    "wb_cicd_kev.png": "On the public interactive workbench, judges can also test every Forge handler offline in the browser, seeing Trivy and OWASP ZAP combine into a failed KEV gate.",
    "wb_secret_block.png": "Attempting to submit an exposed GitHub personal access token or API secret into intake fails closed immediately, protecting storage from credential persistence.",
    "wb_approved_pm.png": "Approved changes unlock structured postmortem drafting directly inside the Custom UI workbench without leaking sensitive material.",
    "slide_06.png": "All twenty-six unit, resolver, and UI view-model tests pass via node test, alongside full Forge manifest validation and strict CSP and XSS checks with zero inline scripts.",
    "slide_07.png": "Deploy Agentic Ops Governance straight onto Jira Cloud with Forge CLI or inspect every handler interactively on the GitHub Pages workbench today.",
}


def synthesize_tts(wav_map: list[tuple[pathlib.Path, pathlib.Path, str, int]]) -> list[tuple[pathlib.Path, float, str, pathlib.Path]]:
  ps_lines = ["Add-Type -AssemblyName System.Speech"]
  for _, wav_path, text, _ in wav_map:
    safe_txt = text.replace("'", "''")
    ps_lines.extend([
        "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer",
        "$s.SelectVoice('Microsoft David Desktop')",
        "$s.Rate = 1",
        f"$s.SetOutputToWaveFile('{str(wav_path)}')",
        f"$s.Speak('{safe_txt}')",
        "$s.Dispose()",
    ])
  ps_script = FRAMES / "synth_tts.ps1"
  ps_script.write_text("\n".join(ps_lines), encoding="utf-8")
  subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_script)], check=True)

  results: list[tuple[pathlib.Path, float, str, pathlib.Path]] = []
  for img_path, wav_path, text, min_sec in wav_map:
    with wave.open(str(wav_path), "rb") as w:
      dur = w.getnframes() / float(w.getframerate())
    seg_dur = max(float(min_sec), round(dur + 0.55, 2))
    results.append((img_path, seg_dur, text, wav_path))
  return results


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

      page.set_viewport_size({"width": 1280, "height": 720})
      page.goto((PRES / "slides.html").as_uri(), wait_until="load")
      slides = page.locator("section.slide")
      for idx in range(slides.count()):
        out = FRAMES / f"slide_{idx + 1:02d}.png"
        slides.nth(idx).screenshot(path=str(out))
        storyboard.append((out, 7 if idx in (0, 2, 3, 5) else 6))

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

  live_shots = [
      p for p in [
          (PRES / "jira-live-cicd-panel.jpg", 7),
          (PRES / "jira-live-approval-pending.jpg", 7),
          (PRES / "jira-live-gate-approved.jpg", 7),
      ]
      if p[0].exists()
  ]
  return storyboard[:5] + live_shots + [(wb_cicd, 6), (wb_secret, 6), (wb_approved, 6)] + storyboard[5:]


def fmt_vtt(sec: float) -> str:
  h = int(sec // 3600)
  m = int((sec % 3600) // 60)
  s = sec % 60.0
  return f"{h:02d}:{m:02d}:{s:06.3f}"


def encode_mp4(plan: list[tuple[pathlib.Path, int]]) -> float:
  tts_inputs = []
  for idx, (img_path, min_sec) in enumerate(plan, 1):
    wav_path = FRAMES / f"tts_{idx:02d}.wav"
    text = NARRATIONS[img_path.name]
    tts_inputs.append((img_path, wav_path, text, min_sec))

  segments = synthesize_tts(tts_inputs)

  seg_mp4s: list[pathlib.Path] = []
  vtt_lines = ["WEBVTT", ""]
  cur_t = 0.0
  for idx, (img_path, seg_dur, text, wav_path) in enumerate(segments, 1):
    seg_out = FRAMES / f"seg_{idx:02d}.mp4"
    subprocess.run(
        [
            "ffmpeg", "-y",
            "-loop", "1", "-t", f"{seg_dur:.2f}", "-i", str(img_path),
            "-i", str(wav_path),
            "-af", f"apad=whole_dur={seg_dur:.2f}",
            "-vf", "fps=30,scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,format=yuv420p",
            "-c:v", "libx264", "-crf", "18",
            "-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "1",
            "-shortest",
            str(seg_out),
        ],
        check=True,
    )
    seg_mp4s.append(seg_out)
    vtt_lines.append(f"{fmt_vtt(cur_t)} --> {fmt_vtt(cur_t + seg_dur)}")
    vtt_lines.append(text)
    vtt_lines.append("")
    cur_t += seg_dur

  concat_file = FRAMES / "ffmpeg_seg_concat.txt"
  concat_file.write_text("\n".join(f"file '{str(p).replace(chr(92), '/')}'" for p in seg_mp4s), encoding="utf-8")

  subprocess.run(
      [
          "ffmpeg", "-y", "-f", "concat", "-safe", "0",
          "-i", str(concat_file),
          "-c", "copy", "-movflags", "+faststart",
          str(MP4_OUT),
      ],
      check=True,
  )
  shutil.copy2(MP4_OUT, DOCS / "demo_walkthrough.mp4")
  VTT_OUT.write_text("\n".join(vtt_lines), encoding="utf-8")
  return cur_t


def main() -> None:
  plan = render_assets()
  total_sec = encode_mp4(plan)
  print("PDF:", PDF_OUT, PDF_OUT.stat().st_size, "bytes")
  print("MP4:", MP4_OUT, MP4_OUT.stat().st_size, "bytes")
  print("VTT:", VTT_OUT, VTT_OUT.stat().st_size, "bytes")
  print(f"Total walkthrough duration: {total_sec:.2f}s")


if __name__ == "__main__":
  main()
