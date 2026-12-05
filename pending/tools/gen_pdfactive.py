import base64, random, sys, zlib, os

out_dir, count = sys.argv[1], int(sys.argv[2])
automatic = len(sys.argv) > 3 and sys.argv[3] == 'auto'
os.makedirs(out_dir, exist_ok=True)
random.seed(4242 + (1 if automatic else 0))

WORDS = ('invoice order shipment quarterly report summary account balance customer service '
         'product delivery schedule payment terms total amount due date reference number '
         'department contact address phone email notes approved pending review signature '
         'budget forecast revenue expense travel training meeting minutes agenda project').split()
COMPANIES = ['Northwind Traders', 'Contoso Ltd', 'Fabrikam Inc', 'Adventure Works',
             'Tailspin Toys', 'Wide World Importers', 'Litware Inc', 'Proseware Inc']


def words(n):
    return ' '.join(random.choice(WORDS) for _ in range(n))


def pdf_string(text):
    return '(' + text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)') + ')'


def lzw_encode(data):
    table = {bytes([i]): i for i in range(256)}
    next_code, width = 258, 9
    out, state = bytearray(), [0, 0]

    def emit(code):
        state[0] = (state[0] << width) | code
        state[1] += width
        while state[1] >= 8:
            state[1] -= 8
            out.append((state[0] >> state[1]) & 0xFF)
        state[0] &= (1 << state[1]) - 1

    emit(256)
    w = b''
    for byte in data:
        wc = w + bytes([byte])
        if wc in table:
            w = wc
            continue
        emit(table[w])
        table[wc] = next_code
        next_code += 1
        if next_code >= (1 << width) and width < 12:
            width += 1
        if next_code >= 4093:
            emit(256)
            table = {bytes([i]): i for i in range(256)}
            next_code, width = 258, 9
        w = bytes([byte])
    if w:
        emit(table[w])
        if next_code + 1 >= (1 << width) and width < 12:
            width += 1
    emit(257)
    if state[1]:
        out.append((state[0] << (8 - state[1])) & 0xFF)
    return bytes(out)


def lzw_decode(data):
    """As pdfminer decodes it, to check the encoder."""
    table = [bytes([i]) for i in range(256)] + [None, None]
    nbits, buffer, bits, previous, out = 9, 0, 0, b'', bytearray()
    for byte in data:
        buffer = (buffer << 8) | byte
        bits += 8
        while bits >= nbits:
            bits -= nbits
            code = (buffer >> bits) & ((1 << nbits) - 1)
            if code == 256:
                table = [bytes([i]) for i in range(256)] + [None, None]
                nbits, previous = 9, b''
                continue
            if code == 257:
                return bytes(out)
            if not previous:
                x = table[code]
            elif code < len(table):
                x = table[code]
                table.append(previous + x[:1])
            else:
                table.append(previous + previous[:1])
                x = table[code]
            if previous:
                n = len(table)
                nbits = 10 if n >= 511 else nbits
                nbits = 11 if n >= 1023 else nbits
                nbits = 12 if n >= 2047 else nbits
            out += x
            previous = x
    return bytes(out)


def run_length_encode(data):
    out = bytearray()
    for at in range(0, len(data), 128):
        chunk = data[at:at + 128]
        out.append(len(chunk) - 1)
        out += chunk
    out.append(128)
    return bytes(out)


FILTERS = {
    'Flate': (['/FlateDecode'], lambda d: zlib.compress(d, 6)),
    'LZW': (['/LZWDecode'], lzw_encode),
    'A85Flate': (['/ASCII85Decode', '/FlateDecode'],
                 lambda d: base64.a85encode(zlib.compress(d)) + b'~>'),
    'AHx': (['/ASCIIHexDecode'], lambda d: d.hex().encode() + b'>'),
    'RL': (['/RunLengthDecode'], run_length_encode),
    'None': ([], lambda d: d),
}


class Writer:
    def __init__(self):
        self.objects = []

    def reserve(self):
        self.objects.append(None)
        return len(self.objects)

    def add(self, body):
        self.objects.append(body if isinstance(body, bytes) else body.encode('latin-1'))
        return len(self.objects)

    def put(self, number, body):
        self.objects[number - 1] = body if isinstance(body, bytes) else body.encode('latin-1')

    def stream(self, entries, data, filter_name='Flate', number=None):
        names, encode = FILTERS[filter_name]
        encoded = encode(data)
        if filter_name == 'LZW':
            assert lzw_decode(encoded) == data, 'LZW round trip'
        filters = ''
        if names:
            filters = ' /Filter ' + (names[0] if len(names) == 1 else '[' + ' '.join(names) + ']')
        body = ('<< %s%s /Length %d >>\nstream\n' % (entries, filters, len(encoded))).encode('latin-1')
        body += encoded + b'\nendstream'
        if number is None:
            return self.add(body)
        self.put(number, body)
        return number

    def classic(self, root, info):
        out = bytearray(b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n')
        offsets = []
        for index, body in enumerate(self.objects):
            offsets.append(len(out))
            out += b'%d 0 obj\n' % (index + 1) + body + b'\nendobj\n'
        xref = len(out)
        out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(self.objects) + 1)
        for offset in offsets:
            out += b'%010d 00000 n \n' % offset
        out += b'trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (
            len(self.objects) + 1, root, info, xref)
        return bytes(out), offsets, xref

    def compressed(self, root, info):
        """PDF 1.5: dictionaries packed in an object stream, a cross-reference stream."""
        packed = [i + 1 for i, body in enumerate(self.objects) if b'stream\n' not in body]
        stream_number = len(self.objects) + 1
        xref_number = stream_number + 1
        header, payload = [], bytearray()
        for number in packed:
            header.append('%d %d' % (number, len(payload)))
            payload += self.objects[number - 1] + b'\n'
        header_bytes = (' '.join(header) + '\n').encode()
        data = zlib.compress(header_bytes + bytes(payload))
        out = bytearray(b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n')
        offsets = {}
        for index, body in enumerate(self.objects):
            if index + 1 in packed:
                continue
            offsets[index + 1] = len(out)
            out += b'%d 0 obj\n' % (index + 1) + body + b'\nendobj\n'
        offsets[stream_number] = len(out)
        out += (b'%d 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n'
                % (stream_number, len(packed), len(header_bytes), len(data)))
        out += data + b'\nendstream\nendobj\n'
        offsets[xref_number] = len(out)
        rows = bytearray(b'\x00' + (0).to_bytes(4, 'big') + (65535).to_bytes(2, 'big'))
        for number in range(1, xref_number + 1):
            if number in packed:
                rows += b'\x02' + stream_number.to_bytes(4, 'big') + packed.index(number).to_bytes(2, 'big')
            else:
                rows += b'\x01' + offsets[number].to_bytes(4, 'big') + b'\x00\x00'
        rows = zlib.compress(bytes(rows))
        out += (b'%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root %d 0 R /Info %d 0 R '
                b'/Filter /FlateDecode /Length %d >>\nstream\n' % (
                    xref_number, xref_number + 1, root, info, len(rows)))
        out += rows + b'\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n' % offsets[xref_number]
        return bytes(out)


def page_content(title, lines, fields_y):
    ops = ['0.2 0.3 0.5 rg', '36 760 540 40 re f', '1 1 1 rg', 'BT /F1 18 Tf 48 774 Td %s Tj ET' % pdf_string(title),
           '0 0 0 rg']
    y = 730
    for line in lines:
        ops.append('BT /F1 10 Tf 48 %d Td %s Tj ET' % (y, pdf_string(line)))
        y -= 14
    for label, field_y in fields_y:
        ops.append('BT /F1 10 Tf 48 %d Td %s Tj ET' % (field_y + 4, pdf_string(label)))
    ops += ['0.5 w', '36 60 m 576 60 l S', 'BT /F1 8 Tf 48 46 Td %s Tj ET' % pdf_string('Page generated for internal use')]
    return '\n'.join(ops).encode('latin-1')


FORMAT_SCRIPTS = [
    ('Amount', 'AFNumber_Format(2, 0, 0, 0, "$", true);', 'AFNumber_Keystroke(2, 0, 0, 0, "$", true);'),
    ('Quantity', 'AFNumber_Format(0, 1, 0, 0, "", true);', 'AFNumber_Keystroke(0, 1, 0, 0, "", true);'),
    ('Date', 'AFDate_FormatEx("mm/dd/yyyy");', 'AFDate_KeystrokeEx("mm/dd/yyyy");'),
    ('Phone', 'AFSpecial_Format(2);', 'AFSpecial_Keystroke(2);'),
    ('Zip', 'AFSpecial_Format(0);', 'AFSpecial_Keystroke(0);'),
    ('Rate', 'AFPercent_Format(1, 0);', 'AFPercent_Keystroke(1, 0);'),
]
VALIDATE = [
    'if (event.value && !/^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$/i.test(event.value)) {\n'
    '    app.alert("Please enter a valid e-mail address.");\n    event.rc = false;\n}',
    'AFRange_Validate(true, 0, true, 10000);',
    'if (event.value.length > 0 && event.value.length < 3) {\n    app.alert("Please enter at least three characters.", 1);\n'
    '    event.rc = false;\n}',
]
DOCUMENT_SCRIPTS = [
    'function formatPhone(value) {\n    var digits = value.replace(/[^0-9]/g, "");\n'
    '    return digits.length == 10 ? "(" + digits.substr(0, 3) + ") " + digits.substr(3, 3) + "-" + digits.substr(6) : value;\n}\n'
    'var today = util.printd("mm/dd/yyyy", new Date());\nthis.getField("Date").value = today;',
    'function requiredFieldsFilled() {\n    var names = ["Name", "Email"];\n    for (var i = 0; i < names.length; i++) {\n'
    '        if (this.getField(names[i]).value == "") return false;\n    }\n    return true;\n}',
]
OPEN_SCRIPTS = [
    'this.print({bUI: true, bSilent: false, bShrinkToFit: true});',
    'this.zoomType = zoomtype.fitW;',
    'app.alert("Please complete every field before printing this form.", 3);',
]


def document(index):
    w = Writer()
    catalog, pages, font, info = w.reserve(), w.reserve(), w.reserve(), w.reserve()
    w.put(font, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    company = random.choice(COMPANIES)
    title = '%s %s' % (company, random.choice(['Invoice', 'Order Form', 'Expense Report', 'Registration Form',
                                               'Quarterly Summary', 'Travel Request']))
    w.put(info, '<< /Title %s /Author %s /Producer (Forms Designer 4.2) /CreationDate (D:2026%02d%02d101500Z) >>' % (
        pdf_string(title), pdf_string(company), random.randint(1, 12), random.randint(1, 28)))
    filter_name = random.choice(list(FILTERS))
    page_count = random.randint(1, 3)
    kids, fields, annotations_of = [], [], {}
    for page_index in range(page_count):
        page = w.reserve()
        kids.append(page)
        lines = [words(random.randint(6, 12)) for _ in range(random.randint(5, 25))]
        fields_y, annotations = [], []
        if page_index == 0:
            chosen = random.sample(FORMAT_SCRIPTS, random.randint(2, len(FORMAT_SCRIPTS)))
            y = 400
            for name, format_script, keystroke in chosen + [('Name', None, None), ('Email', None, None)]:
                aa = ''
                if format_script:
                    aa = ' /AA << /F << /S /JavaScript /JS %s >> /K << /S /JavaScript /JS %s >> >>' % (
                        pdf_string(format_script), pdf_string(keystroke))
                elif name == 'Email':
                    aa = ' /AA << /V << /S /JavaScript /JS %s >> >>' % pdf_string(random.choice(VALIDATE))
                field = w.add('<< /FT /Tx /T %s /Type /Annot /Subtype /Widget /Rect [160 %d 400 %d] /P %d 0 R '
                              '/F 4 /DA (/Helv 10 Tf 0 g) /MK << /BC [0 0 0] >>%s >>' % (
                                  pdf_string(name), y, y + 18, page, aa))
                fields.append(field)
                annotations.append(field)
                fields_y.append((name + ':', y))
                y -= 28
            if random.random() < 0.7:
                total = w.add('<< /FT /Tx /T (Total) /Type /Annot /Subtype /Widget /Rect [160 %d 400 %d] /P %d 0 R /F 4 '
                              '/Ff 1 /DA (/Helv 10 Tf 0 g) /AA << /C << /S /JavaScript /JS %s >> /F << /S /JavaScript '
                              '/JS (AFNumber_Format\\(2, 0, 0, 0, "$", true\\);) >> >> >>' % (
                                  y, y + 18, page, pdf_string('AFSimple_Calculate("SUM", new Array ("Amount", "Quantity"));')))
                fields.append(total)
                annotations.append(total)
                fields_y.append(('Total:', y))
                y -= 28
            buttons = [
                ('Print', '/A << /S /JavaScript /JS (this.print\\({bUI: true}\\);) >>'),
                ('Reset', '/A << /S /ResetForm >>'),
                ('Submit', '/A << /S /SubmitForm /F << /FS /URL /F (https://forms.example.invalid/submit) >> /Flags 4 >>'),
                ('Email', '/A << /S /JavaScript /JS (this.mailDoc\\({bUI: true, cTo: "orders@example.invalid", cSubject: "Order form"}\\);) >>'),
            ]
            x = 48
            for label, action in random.sample(buttons, random.randint(1, 3)):
                button = w.add('<< /FT /Btn /Ff 65536 /T %s /Type /Annot /Subtype /Widget /Rect [%d 100 %d 124] /P %d 0 R '
                               '/F 4 /MK << /CA %s /BG [0.85 0.85 0.85] >> %s >>' % (
                                   pdf_string(label + 'Button'), x, x + 90, page, pdf_string(label), action))
                fields.append(button)
                annotations.append(button)
                x += 110
        if random.random() < 0.5:
            annotations.append(w.add('<< /Type /Annot /Subtype /Link /Rect [48 70 300 84] /Border [0 0 0] '
                                     '/A << /S /URI /URI (https://www.example.com/%s) >> >>' % random.choice(WORDS)))
        content = w.stream('', page_content(title if page_index == 0 else words(3).title(), lines, fields_y), filter_name)
        page_aa = ''
        if automatic and page_index == 0 and random.random() < 0.3:
            page_aa = ' /AA << /O << /S /JavaScript /JS (this.getField\\("Name"\\).setFocus\\(\\);) >> >>'
        w.put(page, '<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 %d 0 R >> >> '
                    '/Contents %d 0 R%s%s >>' % (
                        pages, font, content,
                        (' /Annots [' + ' '.join('%d 0 R' % a for a in annotations) + ']') if annotations else '',
                        page_aa))
    w.put(pages, '<< /Type /Pages /Kids [%s] /Count %d >>' % (' '.join('%d 0 R' % k for k in kids), len(kids)))

    names = []
    attachments = []
    if random.random() < 0.5:
        amount = random.randint(100, 99999) / 100
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:'
               'standard:CrossIndustryInvoice:100" xmlns:ram="urn:un:unece:uncefact:data:standard:'
               'ReusableAggregateBusinessInformationEntity:100">\n  <rsm:ExchangedDocument>\n    <ram:ID>INV-%05d</ram:ID>\n'
               '    <ram:TypeCode>380</ram:TypeCode>\n  </rsm:ExchangedDocument>\n  <rsm:SupplyChainTradeTransaction>\n'
               '    <ram:ApplicableHeaderTradeSettlement>\n      <ram:InvoiceCurrencyCode>EUR</ram:InvoiceCurrencyCode>\n'
               '      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>\n        <ram:GrandTotalAmount>%.2f</ram:GrandTotalAmount>\n'
               '      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>\n    </ram:ApplicableHeaderTradeSettlement>\n'
               '  </rsm:SupplyChainTradeTransaction>\n</rsm:CrossIndustryInvoice>\n') % (index, amount)
        attachments.append(('factur-x.xml', 'text/xml', xml.encode()))
    if random.random() < 0.4:
        rows = ['date,description,amount'] + ['2026-%02d-%02d,%s,%.2f' % (random.randint(1, 12), random.randint(1, 28),
                                                                            words(3), random.random() * 500)
                                              for _ in range(random.randint(5, 60))]
        attachments.append(('expenses.csv', 'text/csv', '\n'.join(rows).encode()))
    if random.random() < 0.2:
        attachments.append(('readme.txt', 'text/plain', ('Instructions\n\n' + words(80)).encode()))
    embedded = []
    for name, mime, data in attachments:
        stream = w.stream('/Type /EmbeddedFile /Subtype /%s /Params << /Size %d >>' % (mime.replace('/', '#2F'), len(data)),
                          data, random.choice(['Flate', 'Flate', 'None']))
        spec = w.add('<< /Type /Filespec /F %s /UF %s /EF << /F %d 0 R >> /AFRelationship /Data >>' % (
            pdf_string(name), pdf_string(name), stream))
        embedded.append((name, spec))
    if embedded:
        names.append('/EmbeddedFiles << /Names [%s] >>' % ' '.join('%s %d 0 R' % (pdf_string(n), s) for n, s in sorted(embedded)))
    extra = ''
    if automatic:
        kind = random.choice(['open', 'document', 'both'])
        if kind in ('document', 'both'):
            script = w.add('<< /S /JavaScript /JS %s >>' % pdf_string(random.choice(DOCUMENT_SCRIPTS)))
            names.append('/JavaScript << /Names [(Init) %d 0 R] >>' % script)
        if kind in ('open', 'both'):
            extra += ' /OpenAction << /S /JavaScript /JS %s >>' % pdf_string(random.choice(OPEN_SCRIPTS))
    elif random.random() < 0.5:
        extra += ' /OpenAction [%d 0 R /FitH null]' % kids[0]
    if random.random() < 0.4:
        outline_items = []
        outlines = w.reserve()
        for page_index, page in enumerate(kids):
            outline_items.append(w.add('<< /Title %s /Parent %d 0 R /Dest [%d 0 R /XYZ 0 792 0] >>' % (
                pdf_string('Section %d' % (page_index + 1)), outlines, page)))
        for position, item in enumerate(outline_items):
            body = w.objects[item - 1][:-2]
            if position > 0:
                body += b' /Prev %d 0 R' % outline_items[position - 1]
            if position + 1 < len(outline_items):
                body += b' /Next %d 0 R' % outline_items[position + 1]
            w.objects[item - 1] = body + b' >>'
        w.put(outlines, '<< /Type /Outlines /First %d 0 R /Last %d 0 R /Count %d >>' % (
            outline_items[0], outline_items[-1], len(outline_items)))
        extra += ' /Outlines %d 0 R /PageMode /UseOutlines' % outlines
    if random.random() < 0.3:
        xmp = ('<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
               '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" '
               'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title><rdf:Alt><rdf:li xml:lang="x-default">%s'
               '</rdf:li></rdf:Alt></dc:title></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>') % title
        metadata = w.stream('/Type /Metadata /Subtype /XML', xmp.encode('latin-1'), 'None')
        extra += ' /Metadata %d 0 R' % metadata
    w.put(catalog, '<< /Type /Catalog /Pages %d 0 R /AcroForm << /Fields [%s] /NeedAppearances true '
                   '/DA (/Helv 0 Tf 0 g) /DR << /Font << /Helv %d 0 R >> >> >>%s%s >>' % (
                       pages, ' '.join('%d 0 R' % f for f in fields), font,
                       (' /Names << ' + ' '.join(names) + ' >>') if names else '', extra))

    if random.random() < 0.35:
        return w.compressed(catalog, info)
    data, offsets, xref = w.classic(catalog, info)
    if fields and random.random() < 0.4:
        name_field = fields[0]
        body = w.objects[name_field - 1].rstrip(b'>').rstrip() + b' /V (Jane Doe) >>'
        update = bytearray(data)
        offset = len(update)
        update += b'%d 0 obj\n' % name_field + body + b'\nendobj\n'
        new_xref = len(update)
        update += b'xref\n0 1\n0000000000 65535 f \n%d 1\n%010d 00000 n \n' % (name_field, offset)
        update += b'trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n' % (
            len(w.objects) + 1, catalog, info, xref, new_xref)
        data = bytes(update)
    return data


for index in range(count):
    with open(os.path.join(out_dir, '%s_%03d.pdf' % ('auto' if automatic else 'form', index)), 'wb') as handle:
        handle.write(document(index))
print('wrote', count, file=sys.stderr)
