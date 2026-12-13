"""Python 3.10+ | python -m pip install "Flask>=3.1,<4" | python mini_cdn.py

Для публикации за HTTPS-прокси задайте UPLOAD_KEY и PUBLIC_URL
(например https://files.example.org). Запускайте через WSGI-сервер,
например gunicorn mini_cdn:app. Разрешите в прокси запросы до 101 МиБ.
Ссылка открыта всем, кто её знает. Имя файла легко угадать.
"""
import os
import secrets
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from flask import Flask, abort, render_template_string, request, send_file, url_for

app = Flask(__name__, static_folder=None)
ROOT = Path(__file__).resolve().parent / "uploads"
KEY = os.getenv("UPLOAD_KEY", "")
BASE = os.getenv("PUBLIC_URL", "").rstrip("/")
LIMIT = 100 * 1024**2
app.config.update(MAX_CONTENT_LENGTH=LIMIT + 1024**2, MAX_FORM_PARTS=3)
if not KEY:
    app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1", "[::1]"]

PAGE = """
<!doctype html>
<html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Файл по ссылке</title>
<style>
*{box-sizing:border-box}
body{margin:0;display:grid;place-items:center;min-height:100svh;background:#eef3f8;color:#182740;font:16px system-ui}
main{width:min(92vw,490px);background:white;border-radius:24px;padding:clamp(20px,5vw,36px);box-shadow:0 12px 50px #19396412}
h1{font-size:28px;letter-spacing:-1px;margin:0 0 22px}
.drop{position:relative;display:grid;text-align:center;gap:10px;justify-items:center;border:2px dashed #9cb2eb;border-radius:16px;background:#f5f8ff;padding:32px 10px;color:#234ebe}
.drop:hover,.drop:focus-within{background:#e8efff}
[type=file]{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer}
small,p{color:#53657d;font-size:14px}
input,button{width:100%;font:inherit;border:1px solid #ccd6e5;padding:12px;border-radius:10px;margin-top:10px}
button{color:white;background:#2959d9;border:0;cursor:pointer;font-weight:600}
button:hover{background:#1947c1}
p{overflow-wrap:anywhere;margin-bottom:0}
a{color:#234ebe}
</style>
<main>
<h1>Файл по ссылке</h1>
{% if locked %}<input type="password" id="key" placeholder="Ключ загрузки" aria-label="Ключ загрузки" style="margin:0 0 16px">{% endif %}
<label class="drop">
<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V3m-5 5 5-5 5 5M4 15v4q0 2 2 2h12q2 0 2-2v-4"/></svg>
<strong>Выберите или перетащите файл</strong><small>До 100 МиБ · загрузка начнётся сразу</small>
<input type="file" id="pick"></label>
<p role="status" id="msg">Файлы публичны. Загрузка с тем же именем заменит прежний файл.</p>
<section hidden id="result">
<input readonly aria-label="Прямая ссылка" id="link" onclick="this.select()">
<button id="copy">Скопировать ссылку</button>
<p><a id="openFile" rel="noreferrer" target="_blank">Открыть файл ↗</a></p>
</section>
</main>
<script>
const el=id=>document.getElementById(id), pick=el('pick'), link=el('link'), msg=el('msg');
pick.onchange=async()=>{
 const file=pick.files[0];
 if(!file)return;
 pick.value=''; el('result').hidden=true;
 if(file.size>{{ limit }}){msg.textContent='Файл больше 100 МиБ';return}
 const data=new FormData(); data.append('file',file);
 pick.disabled=true; msg.textContent='Загружаем…';
 try{
  const res=await fetch('/upload',{method:'POST',body:data,headers:{'X-Upload-Key':encodeURIComponent(el('key')?.value||'')}});
  const body=await res.json();
  if(!res.ok){msg.textContent=body.error;return}
  el('openFile').href=body.url;
  link.value=body.url.replace(/(?:%[89A-F][0-9A-F])+/gi,part=>decodeURIComponent(part));
  msg.textContent='Готово · '+file.name;
  el('copy').textContent='Скопировать ссылку'; el('result').hidden=false;
 }catch{msg.textContent='Ошибка загрузки. Проверьте соединение и повторите попытку.'}
 finally{pick.disabled=false}
};
el('copy').onclick=async()=>{
 try{await navigator.clipboard.writeText(link.value);el('copy').textContent='Скопировано'}
 catch{link.focus();link.select();msg.textContent='Скопируйте выделенную ссылку вручную.'}
};
</script></html>
"""


@app.get("/")
def index():
    return render_template_string(PAGE, locked=bool(KEY), limit=LIMIT)


@app.errorhandler(413)
def too_large(error):
    return {"error": "Файл больше 100 МиБ"}, 413


@app.post("/upload")
def upload():
    from urllib.parse import unquote
    if not KEY and request.remote_addr not in ("127.0.0.1", "::1"):
        abort(403)
    if "X-Upload-Key" not in request.headers or not secrets.compare_digest(
        unquote(request.headers["X-Upload-Key"]).encode(), KEY.encode()
    ):
        return {"error": "Проверьте ключ и выберите файл ещё раз."}, 403
    item = request.files.get("file")
    if not item or not item.filename:
        return {"error": "Выберите файл"}, 400
    name = item.filename.replace(chr(92), "/").split("/")[-1]
    if name in ("", ".", "..") or not name.isprintable():
        return {"error": "Выберите файл с другим именем"}, 400
    item.stream.seek(0, 2)
    if item.stream.tell() > LIMIT:
        abort(413)
    item.stream.seek(0)
    try:
        ROOT.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=ROOT, delete=False) as tmp:
            try:
                item.save(tmp)
                tmp.close()
                # Заменяем файл только после успешной записи новой версии.
                os.replace(tmp.name, storage_path(name))
            finally:
                Path(tmp.name).unlink(missing_ok=True)
    except OSError:
        return {"error": "Не удалось записать файл на диск"}, 507
    path = url_for("download", name=name)
    return {"url": (BASE or request.host_url.rstrip("/")) + path}, 201


def storage_path(name):
    # Имя из URL никогда не используется напрямую как путь на диске.
    return ROOT / sha256(name.encode()).hexdigest()


@app.get("/<name>")
def download(name):
    try:
        inline = Path(name).suffix.lower() in {".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".mp4", ".mp3", ".webm"}
        response = send_file(storage_path(name), download_name=name, as_attachment=not inline,
                             conditional=False, etag=False)
        response.headers.pop("Last-Modified", None)
        response.headers["Cache-Control"] = "no-store"
        response.make_conditional(request, accept_ranges=True, complete_length=response.content_length)
    except FileNotFoundError:
        abort(404)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
