"""Headless-Chrome screenshots of the console over the DevTools protocol.

Usage: python shoot.py <base-url> <out-dir> <step> [<step> ...]
Steps:
  login:<user>:<pass>[:admin]    sign in through the API (sets the session cookie)
  goto:<path>                    navigate
  wait:<seconds>
  eval:<js>                      run JavaScript in the page
  shot:<name>[:<width>x<height>] full-page PNG
  pdf:<name>                     print the page to PDF
"""
import asyncio, base64, json, os, subprocess, sys, tempfile, time, urllib.request
import websockets

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


async def main(base, out, steps):
    port = 9333
    prof = tempfile.mkdtemp(prefix="cdp-")
    proc = subprocess.Popen([CHROME, "--headless=new", f"--remote-debugging-port={port}", f"--user-data-dir={prof}",
                             "--window-size=1600,1000", "--hide-scrollbars", "--force-device-scale-factor=1", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json"))
                page = next(t for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.2)
        async with websockets.connect(page["webSocketDebuggerUrl"], max_size=200_000_000) as ws:
            n = 0

            async def cdp(method, **params):
                nonlocal n
                n += 1
                my = n
                await ws.send(json.dumps({"id": my, "method": method, "params": params}))
                while True:
                    m = json.loads(await ws.recv())
                    if m.get("method") == "Runtime.exceptionThrown":
                        d = m["params"]["exceptionDetails"]
                        print("  PAGE ERROR:", d.get("exception", {}).get("description", d.get("text", ""))[:300])
                    if m.get("id") == my:
                        if "error" in m:
                            raise RuntimeError(f"{method}: {m['error']}")
                        return m.get("result", {})

            await cdp("Page.enable")
            await cdp("Runtime.enable")
            await cdp("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)

            async def js(expr):
                r = await cdp("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
                if r.get("exceptionDetails"):
                    print("  js error:", r["exceptionDetails"].get("exception", {}).get("description", r["exceptionDetails"]))
                return r.get("result", {}).get("value")

            for step in steps:
                kind, _, arg = step.partition(":")
                if kind == "goto":
                    await cdp("Page.navigate", url=base + arg)
                    await asyncio.sleep(2.5)
                elif kind == "login":
                    parts = arg.split(":")
                    await cdp("Page.navigate", url=base + "/404.html")
                    await asyncio.sleep(1)
                    body = json.dumps({"user": parts[0], "pass": parts[1], "portal": "admin" if len(parts) > 2 else "console"})
                    print("  login:", await js(f"fetch('/api/login',{{method:'POST',headers:{{'content-type':'application/json'}},body:{json.dumps(body)}}}).then(r=>r.status)"))
                elif kind == "wait":
                    await asyncio.sleep(float(arg))
                elif kind == "eval":
                    print("  eval:", await js(arg))
                elif kind == "shot":
                    name, _, size = arg.partition(":")
                    w, h = (int(x) for x in (size or "1600x1000").split("x"))
                    await cdp("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=w < 700)
                    await asyncio.sleep(0.8)
                    r = await cdp("Page.captureScreenshot", format="png")
                    p = os.path.join(out, name + ".png")
                    open(p, "wb").write(base64.b64decode(r["data"]))
                    print("  shot:", p)
                    await cdp("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
                elif kind == "pdf":
                    r = await cdp("Page.printToPDF", printBackground=True, preferCSSPageSize=False, paperWidth=8.27, paperHeight=11.69,
                                  marginTop=0.4, marginBottom=0.4, marginLeft=0.4, marginRight=0.4)
                    p = os.path.join(out, arg + ".pdf")
                    open(p, "wb").write(base64.b64decode(r["data"]))
                    print("  pdf:", p)
    finally:
        proc.terminate()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
