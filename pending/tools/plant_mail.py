import io, os, sys, zipfile
from email.message import EmailMessage
from email.policy import SMTP
out = sys.argv[1]
def zipped(name):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, "' an empty script, for a scanner test\r\n")
    return buf.getvalue()
for tag, name in [('remittance', 'Remittance.vbs'), ('toa', '7file.js')]:
    data = zipped(name)
    m = EmailMessage()
    m['From'] = 'sender@example.invalid'; m['To'] = 'reader@example.invalid'
    m['Subject'] = 'scanner test'; m.set_content('A test attachment follows.\n')
    m.add_attachment(data, maintype='application', subtype='zip', filename='documents.zip')
    open(os.path.join(out, f'{tag}.eml'), 'wb').write(m.as_bytes(policy=SMTP))
    open(os.path.join(out, f'{tag}-alone.zip'), 'wb').write(data)
