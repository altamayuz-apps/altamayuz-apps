#!/usr/bin/env python3
# اختبار تكامل لخادم Hima Security Relay — مكتبة بايثون القياسية فقط.
# الاستعمال:  python3 test_relay.py [http://localhost:8080]
# يحاكي كاميرا تسجّل وترسل إطارات وصوتاً وحالة، ومشاهداً بعيداً يستلم
# البث والصوت ويرسل أمراً وكلاماً، ويتحقق أن المفتاح الخاطئ يُرفض 401.
import base64
import json
import math
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080").rstrip("/")
ROOM = "123456"
KEY = "sirr-qawi-123"
WRONG = "ghalat"

# JPEG صغير صالح (1x1)؛ الإطار الثاني يضيف مقطع تعليق ليختلف عن الأول.
JPEG1 = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////"
    "2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAAQABADAREAAhEBAxEB"
    "/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q=="
)
_comment = b"frame-2"
JPEG2 = JPEG1[:2] + b"\xff\xfe" + struct.pack(">H", len(_comment) + 2) + _comment + JPEG1[2:]

passed = []


def check(name, cond, extra=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {extra}" if extra else ""))
    passed.append(bool(cond))
    if not cond:
        raise SystemExit(f"فشل الاختبار: {name}")


def req(method, path, key=None, body=None, ctype=None, timeout=10):
    url = BASE + path
    headers = {}
    if key:
        headers["X-Hima-Key"] = key
    if ctype:
        headers["Content-Type"] = ctype
    r = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def pcm_sine(seconds=0.25, freq=440):
    n = int(16000 * seconds)
    return b"".join(
        struct.pack("<h", int(12000 * math.sin(2 * math.pi * freq * i / 16000)))
        for i in range(n)
    )


class StreamReader(threading.Thread):
    """يقرأ بثاً (MJPEG أو WAV) في الخلفية ويجمع ما وصله."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.url = BASE + path
        self.data = bytearray()
        self.headers = None
        self.status = None
        self.error = None
        self.stop_flag = threading.Event()

    def run(self):
        try:
            with urllib.request.urlopen(self.url, timeout=15) as resp:
                self.status = resp.status
                self.headers = resp.headers
                while not self.stop_flag.is_set():
                    chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                    if not chunk:
                        break
                    self.data += chunk
        except Exception as e:  # noqa: BLE001
            self.error = e

    def wait_for(self, predicate, timeout=8):
        end = time.time() + timeout
        while time.time() < end:
            if predicate(bytes(self.data)):
                return True
            time.sleep(0.05)
        return predicate(bytes(self.data))


def main():
    print(f"الخادم: {BASE}")

    # 1) الصحة والصفحة الرئيسية
    code, _, body = req("GET", "/health")
    check("GET /health", code == 200 and json.loads(body) == {"ok": True}, body.decode())
    code, headers, body = req("GET", "/")
    check("الصفحة الرئيسية العربية", code == 200 and "خادم الوسيط" in body.decode("utf-8"))

    # 2) تسجيل الكاميرا + رفض مفتاح مختلف لنفس الغرفة
    q = urllib.parse.urlencode({"room": ROOM, "name": "كاميرا الباب"})
    code, _, body = req("POST", f"/relay/register?{q}", key=KEY, body=b"")
    d = json.loads(body)
    check("تسجيل الكاميرا", code == 200 and d["ok"] and d["room"] == ROOM, body.decode())
    code, _, _ = req("POST", f"/relay/register?{q}", key=WRONG, body=b"")
    check("تسجيل بمفتاح مختلف يُرفض 401", code == 401, f"code={code}")
    code, _, _ = req("POST", "/relay/register?room=12", key=KEY, body=b"")
    check("رمز غرفة غير 6 أرقام يُرفض 400", code == 400, f"code={code}")

    # 3) مشاهد بعيد يفتح بث الصورة والصوت قبل إرسال الكاميرا
    stream = StreamReader(f"/relay/stream?room={ROOM}&key={KEY}")
    audio = StreamReader(f"/relay/audio.wav?room={ROOM}&key={KEY}")
    stream.start()
    audio.start()
    time.sleep(0.5)
    check(
        "بث MJPEG بدأ",
        stream.status == 200
        and "multipart/x-mixed-replace" in (stream.headers.get("Content-Type") or ""),
        str(stream.headers.get("Content-Type") if stream.headers else stream.error),
    )
    check(
        "بث WAV بدأ بترويسة صحيحة",
        audio.wait_for(lambda b: len(b) >= 44)
        and bytes(audio.data[:4]) == b"RIFF"
        and struct.unpack("<I", bytes(audio.data[24:28]))[0] == 16000
        and struct.unpack("<H", bytes(audio.data[22:24]))[0] == 1
        and struct.unpack("<H", bytes(audio.data[34:36]))[0] == 16,
    )

    # 4) الكاميرا ترسل إطارات وصوتاً وحالة
    for i, frame in enumerate([JPEG1, JPEG2, JPEG1, JPEG2, JPEG1]):
        code, _, body = req("POST", f"/relay/frame?room={ROOM}", key=KEY,
                            body=frame, ctype="image/jpeg")
        assert code == 200, (code, body)
        time.sleep(0.1)
    cam_pcm = pcm_sine(0.25, 440)
    code, _, _ = req("POST", f"/relay/audio?room={ROOM}", key=KEY,
                     body=cam_pcm, ctype="application/octet-stream")
    check("الكاميرا أرسلت 5 إطارات وصوتاً", code == 200)
    code, _, _ = req("POST", f"/relay/status?room={ROOM}", key=KEY,
                     body=json.dumps({"battery": 80, "motion": True,
                                      "name": "كاميرا الباب"}).encode(),
                     ctype="application/json")
    check("الكاميرا أرسلت الحالة", code == 200)

    # 5) المشاهد استلم الإطارات والصوت فعلاً
    ok = stream.wait_for(lambda b: b.count(b"\xff\xd8") >= 3 and b"--frame" in b)
    check("المشاهد استلم إطارات MJPEG", ok,
          f"frames~{bytes(stream.data).count(bytes([0xFF,0xD8]))} bytes={len(stream.data)}")
    ok = audio.wait_for(lambda b: cam_pcm[:2000] in b)
    check("المشاهد استلم صوت الكاميرا PCM داخل WAV", ok, f"bytes={len(audio.data)}")

    # 6) حالة المشاهد: online وآخر إطار والبيانات
    code, _, body = req("GET", f"/relay/status?room={ROOM}&key={KEY}")
    d = json.loads(body)
    check("GET status: online + بطارية + حركة",
          code == 200 and d["online"] is True and 0 <= d["lastFrameAgeMs"] < 10000
          and d["status"]["battery"] == 80 and d["status"]["motion"] is True
          and d["name"] == "كاميرا الباب",
          body.decode())

    # 7) أمر من المشاهد تسحبه الكاميرا مرة واحدة ثم يفرغ
    code, _, _ = req("POST", f"/relay/cmd?room={ROOM}&action=torch&v=1", key=KEY, body=b"")
    check("المشاهد أرسل أمر torch=1", code == 200)
    code, _, body = req("GET", f"/relay/cmds?room={ROOM}", key=KEY)
    cmds = json.loads(body)
    check("الكاميرا سحبت الأمر", code == 200 and len(cmds) == 1
          and cmds[0]["action"] == "torch" and cmds[0]["v"] == "1", body.decode())
    code, _, body = req("GET", f"/relay/cmds?room={ROOM}", key=KEY)
    check("الطابور فرغ بعد السحب", json.loads(body) == [], body.decode())

    # 8) كلام المشاهد يصل الكاميرا عبر talk.wav
    talk = StreamReader(f"/relay/talk.wav?room={ROOM}&key={KEY}")
    talk.start()
    time.sleep(0.5)
    talk_pcm = pcm_sine(0.25, 880)
    code, _, _ = req("POST", f"/relay/talk?room={ROOM}", key=KEY,
                     body=talk_pcm, ctype="application/octet-stream")
    ok = talk.wait_for(lambda b: talk_pcm[:2000] in b)
    check("كلام المشاهد وصل الكاميرا WAV/PCM", code == 200 and ok,
          f"bytes={len(talk.data)}")

    # 9) المفتاح الخاطئ مرفوض في كل الاتجاهات
    for name, method, path, body in [
        ("stream", "GET", f"/relay/stream?room={ROOM}&key={WRONG}", None),
        ("audio.wav", "GET", f"/relay/audio.wav?room={ROOM}&key={WRONG}", None),
        ("status", "GET", f"/relay/status?room={ROOM}&key={WRONG}", None),
        ("frame", "POST", f"/relay/frame?room={ROOM}", JPEG1),
        ("cmd", "POST", f"/relay/cmd?room={ROOM}&action=torch&v=0", b""),
        ("cmds", "GET", f"/relay/cmds?room={ROOM}", None),
    ]:
        code, _, _ = req(method, path, key=WRONG if "key=" not in path else None, body=body)
        check(f"مفتاح خاطئ يُرفض 401: {name}", code == 401, f"code={code}")

    # 10) حدود الحجم ونوع الإطار وغرفة غير موجودة وCORS
    big = b"\xff\xd8" + b"\x00" * (2 * 1024 * 1024)
    code, _, _ = req("POST", f"/relay/frame?room={ROOM}", key=KEY, body=big)
    check("إطار أكبر من 2MB يُرفض 413", code == 413, f"code={code}")
    code, _, _ = req("POST", f"/relay/frame?room={ROOM}", key=KEY, body=b"not-a-jpeg")
    check("إطار غير JPEG يُرفض 400", code == 400, f"code={code}")
    code, _, body = req("GET", f"/relay/status?room=999999&key={KEY}")
    check("غرفة غير موجودة 404 وonline=false",
          code == 404 and json.loads(body)["online"] is False, f"code={code}")
    code, headers, _ = req("OPTIONS", "/relay/stream")
    check("CORS preflight", code == 204
          and headers.get("Access-Control-Allow-Origin") == "*")

    for s in (stream, audio, talk):
        s.stop_flag.set()
    print(f"\n✅ نجح {sum(passed)}/{len(passed)} اختباراً")


if __name__ == "__main__":
    main()
