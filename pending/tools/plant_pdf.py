import io, os, sys, zipfile, zlib

out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def pdf(objects):
    """`objects`: (dictionary, stream or None); object 1 is the catalog, 2 the page tree."""
    body = bytearray(b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n')
    offsets = []
    every = [(b'<< /Type /Catalog /Pages 2 0 R >>', None), (b'<< /Type /Pages /Kids [] /Count 0 >>', None)] + objects
    for index, (dictionary, stream) in enumerate(every):
        offsets.append(len(body))
        body += b'%d 0 obj\n' % (index + 1)
        if stream is None:
            body += dictionary
        else:
            body += dictionary[:-2] + b'/Length %d >>\nstream\n' % len(stream) + stream + b'\nendstream'
        body += b'\nendobj\n'
    xref = len(body)
    body += b'xref\n0 %d\n0000000000 65535 f \n' % (len(every) + 1)
    for offset in offsets:
        body += b'%010d 00000 n \n' % offset
    body += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(every) + 1, xref)
    return bytes(body)


def flate(data):
    return zlib.compress(data)


def script_stream(script):
    return (b'<< /Filter /FlateDecode >>', flate(script))


def hex_script(script):
    return (b'<< /S /JavaScript /JS <' + script.hex().encode() + b'> >>', None)


plants = {}

cve_2017_3118 = b'this.exportDataObject({ cName: "report.diagcab", nLaunch: 0 });\n'
plants['cve_2017_3118'] = (pdf([script_stream(cve_2017_3118)]), cve_2017_3118)

agent = (b'var buffer = new Uint32Array(16);\nthis.addAnnot({ page: 0, type: "Text" });\n'
         b'var annotations = this.getAnnots({ nPage: 0 });\nannotations[0].destroy();\n')
plants['agent_9981253'] = (pdf([script_stream(agent)]), agent)

cve_2015_4451 = b'var x = { ansendapprovaltoauthorenabled: false };\nx.requestpermission = null;\n'
plants['cve_2015_4451'] = (pdf([hex_script(cve_2015_4451)]), cve_2015_4451)

lines = [b'BT /F2 14 Tf 72 720 Td (Invoice) Tj ET', b'BT /F1 12 Tf 72 700 Td (Current balance) Tj ET',
         b'BT /F1 12 Tf 72 680 Td (Payment report) Tj ET']
lines += [b'BT /F1 12 Tf 72 %d Td (Line item) Tj ET' % (660 - 20 * i) for i in range(5)]
lines += [b'BT /F1 0.8 Tf 72 %d Td (x) Tj ET' % (500 - i) for i in range(16)]
emotet = b'\n'.join(lines) + b'\n'
plants['emotet0'] = (pdf([(b'<< /Filter /FlateDecode >>', flate(emotet))]), emotet)

lure = (b'<!DOCTYPE html>\n<html><head><title>Shared file</title></head><body>\n'
        b'<p>A document has been sent to you with OneDrive, access the document by clicking the button below</p>\n'
        b'<p><a href="https://example.invalid/">View document</a></p>\n</body></html>\n')
plants['onedrive'] = (pdf([(b'<< /Type /EmbeddedFile /Subtype /text#2Fhtml /Filter /FlateDecode >>', flate(lure))]), lure)

launch = b'<< /Type /OpenAction /S /Launch /Win << /F (cmd.exe) /P (/c echo scanner test) >> >>\n'
objstm = b'9 0 ' + launch
plants['powershell_launch'] = (pdf([(b'<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode >>', flate(objstm))]), launch)

for name, (document, text) in plants.items():
    open(os.path.join(out, name + '.pdf'), 'wb').write(document)
    open(os.path.join(out, name + '-alone.txt'), 'wb').write(text)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name + '.pdf', document)
    open(os.path.join(out, name + '-zipped.zip'), 'wb').write(buffer.getvalue())
print('wrote', len(plants), file=sys.stderr)
