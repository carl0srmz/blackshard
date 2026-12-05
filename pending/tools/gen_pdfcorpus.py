import os, random, shutil, subprocess, sys
S, out, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
os.makedirs(out, exist_ok=True)
random.seed(20261205)
edge = r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
profile = os.path.join(S, 'edge-profile3')
pages = sorted(os.listdir(os.path.join(S, 'htmlcorpus')))
random.shuffle(pages)
done = 0
for page in pages:
    if done >= count:
        break
    source = os.path.join(S, 'htmlcorpus', page)
    target = os.path.join(out, 'edge_%04d.pdf' % done)
    try:
        subprocess.run([edge, '--headless', '--disable-gpu', '--disable-component-update',
                        '--disable-background-networking', '--no-first-run',
                        '--no-default-browser-check', '--disable-extensions',
                        '--user-data-dir=' + profile,
                        '--host-resolver-rules=MAP * ~NOTFOUND',
                        '--no-pdf-header-footer',
                        '--print-to-pdf=' + target, 'file:///' + source.replace(os.sep, '/')],
                       timeout=60, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        continue
    if os.path.exists(target) and os.path.getsize(target) > 0:
        done += 1
found = os.path.join(S, 'pdfs-found.txt')
for index, line in enumerate(open(found, encoding='utf-8') if os.path.isfile(found) else []):
    path = line.strip()
    if path.startswith('/c/'):
        path = 'C:/' + path[3:]
    if os.path.isfile(path):
        shutil.copy(path, os.path.join(out, 'sys_%02d_' % index + os.path.basename(path).replace(' ', '_')))
print('printed', done, file=sys.stderr)
