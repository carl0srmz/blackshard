import os, random, shutil, sys, io, zipfile, glob, sysconfig
from email.message import EmailMessage
from email.policy import SMTP
from email import generator

S, out = sys.argv[1], sys.argv[2]
random.seed(20261205)
os.makedirs(out, exist_ok=True)
py = os.path.join(sysconfig.get_paths()['stdlib'], 'test', 'test_email', 'data')
for f in glob.glob(os.path.join(py, 'msg_*.txt')):
    shutil.copy(f, os.path.join(out, 'py_' + os.path.basename(f)))

def pick(corpus, per_ext, limit_bytes):
    by = {}
    for f in os.listdir(os.path.join(S, corpus)):
        p = os.path.join(S, corpus, f)
        try: size = os.path.getsize(p)
        except OSError: continue
        if size == 0 or size > limit_bytes: continue
        by.setdefault(f.rsplit('.', 1)[-1].lower(), []).append(p)
    chosen = []
    for ext, files in sorted(by.items()):
        random.shuffle(files)
        chosen += files[:per_ext]
    random.shuffle(chosen)
    return chosen

files = pick('fpcorpus', 12, 4 << 20) + pick('fpcorpus2', 12, 4 << 20)
pages = [os.path.join(S, 'htmlcorpus', f) for f in sorted(os.listdir(os.path.join(S, 'htmlcorpus')))]
random.shuffle(pages)
print('attachments', len(files), 'pages', len(pages), file=sys.stderr)

def short(path):
    name = os.path.basename(path).split('__')[-1]
    return name[-80:]

def message(i, attachments, html=None, forward=None):
    m = EmailMessage()
    m['From'] = f'Sender {i} <sender{i}@example.invalid>'
    m['To'] = 'reader@example.invalid'
    m['Subject'] = f'Documents for review #{i}'
    m['Date'] = 'Mon, 01 Jun 2026 09:00:00 +0000'
    m['Message-ID'] = f'<{i}@example.invalid>'
    text = f'Hello,\n\nPlease find the requested files attached ({len(attachments)}).\n\nRegards,\nSender {i}\n'
    m.set_content(text, cte=random.choice(['quoted-printable', 'base64', '7bit']))
    if html is not None:
        m.add_alternative(html, subtype='html', cte=random.choice(['quoted-printable', 'base64']))
    for path, data in attachments:
        m.add_attachment(data, maintype='application', subtype='octet-stream', filename=short(path))
    if forward is not None:
        m.add_attachment(forward)
    return m

def write(name, m):
    with open(os.path.join(out, name), 'wb') as h:
        h.write(m.as_bytes(policy=SMTP))

def read(p):
    with open(p, 'rb') as h: return h.read()

n = 0
queue = list(files)
while queue:
    i = n; n += 1
    k = random.choice([1, 1, 1, 2, 3])
    batch = [(p, read(p)) for p in queue[:k]]; del queue[:k]
    style = random.random()
    html = None
    if pages and style < 0.3:
        try: html = read(pages.pop()).decode('utf-8')
        except UnicodeDecodeError: html = None
    if style > 0.85:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            for p, data in batch: z.writestr(short(p), data)
        batch = [('files.zip', buf.getvalue())]
    m = message(i, batch, html)
    if 0.75 < style <= 0.85:
        m = message(i + 100000, [], None, forward=m)
    write(f'mail_{i:04d}.eml', m)

for j in range(300):
    if not pages: break
    try: html = read(pages.pop()).decode('utf-8')
    except UnicodeDecodeError: continue
    write(f'news_{j:03d}.eml', message(50000 + j, [], html))

with open(os.path.join(out, 'inbox.mbox'), 'wb') as h:
    for j in range(60):
        m = message(70000 + j, [(f, read(f)) for f in files[j:j + 1] if os.path.getsize(f) < 200000])
        h.write(b'From sender@example.invalid Mon Jun  1 09:00:00 2026\n')
        h.write(m.as_bytes(policy=SMTP).replace(b'\r\n', b'\n').replace(b'\nFrom ', b'\n>From '))
        h.write(b'\n')
print('mails', n, file=sys.stderr)
