"""Genera data.js cifrado por DNI a partir del Excel de vacaciones.
Uso: python scripts/build_data.py ruta/al/excel.xlsx data.js
Cada registro solo puede leerse con el DNI correcto (PBKDF2 + AES-GCM)."""
import openpyxl, json, os, sys, re, hashlib, base64, datetime as dt, collections
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITER = 60000
MESES = ['enero','febrero','marzo','abril','mayo','junio','julio','agosto','septiembre','octubre','noviembre','diciembre']


ERRORES_FORMULA = []
def num(v, col='', cod=''):
    """Valor numérico de una celda (también si viene de una fórmula). Si la fórmula dio error (#N/A, #¡DIV/0!...)
    o texto, se anota para detener la actualización con un mensaje claro (no se publica un 0 falso)."""
    if v is None or v == '': return 0
    if isinstance(v, bool): return int(v)
    if isinstance(v, (int, float)): return v
    try: return float(str(v).replace(',', '.').strip())
    except ValueError:
        ERRORES_FORMULA.append(f'Código {cod} · columna {col} · valor {v}'); return 0

def fallar_si_errores():
    """Si alguna celda de números tiene error de fórmula o texto, se detiene SIN publicar (la página queda con los datos anteriores)."""
    if ERRORES_FORMULA:
        sys.exit(f'ERROR: {len(ERRORES_FORMULA)} celda(s) del Excel tienen error de fórmula o texto donde debería haber un número. '
                 'Corrígelas y vuelve a ejecutar. No se publicó nada; la página sigue con los datos anteriores.\n  '
                 + '\n  '.join(ERRORES_FORMULA[:40]) + ('\n  ...' if len(ERRORES_FORMULA) > 40 else ''))

def main(src, out):
    wb = openpyxl.load_workbook(src, data_only=True)
    d = wb['DETALLE']
    # Fila de encabezados: la que contiene CODIGO y DNI
    hrow = next(r for r in range(1, 30) if any(str(c.value).strip().upper() == 'DNI' for c in d[r] if c.value))
    hdr = [str(c.value).strip().upper() if c.value else '' for c in d[hrow]]
    def find(prefix):
        for i, h in enumerate(hdr):
            if h.startswith(prefix): return i
        raise SystemExit(f'No se encontró la columna "{prefix}" en la hoja DETALLE')
    C = {k: find(k) for k in ['CODIGO','APELLIDOS Y NOMBRES','DNI','FECHA INGRESO','PROGRAMAR DIAS PENDIENTES',
         'SALDO EN DIAS AL','RIESGO A VENCER','DIAS CRITICOS','DIAS PNDTS','DIAS TRUNCOS','FECHA DE INGRESO GRUPO',
         'TIEMPO DE SERVICIO','AHORRO COMPARTIDO DE LO QUE PODRA SER','AHORRO COMPARTIDO ACTUAL']}
    m = re.search(r'(\d{1,2})/(\d{1,2})/(\d{4})', hdr[C['SALDO EN DIAS AL']])
    cut = dt.date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
    corte = None
    for r in range(1, hrow):
        for c in d[r]:
            if isinstance(c.value, dt.datetime): corte = c.value
    goz = collections.defaultdict(list); fechas = []
    for r in wb['Gozadas'].iter_rows(min_row=3, values_only=True):
        if r[0] and isinstance(r[2], dt.datetime):
            goz[str(r[0]).strip()].append([r[2].strftime('%d/%m/%Y'), r[3].strftime('%d/%m/%Y'), int(round(r[4] or 0))])
            fechas.append(r[2])
    plain = {}
    for r in d.iter_rows(min_row=hrow + 1, values_only=True):
        if not r[C['CODIGO']] or r[C['DNI']] in (None, ''): continue
        v = r[C['DNI']]
        dni = str(v).strip().upper()
        if isinstance(v, (int, float)): dni = str(int(v)).zfill(8)
        cod = str(r[C['CODIGO']]).strip()
        g = lambda k: num(r[C[k]], k, r[C['CODIGO']])
        ing = r[C['FECHA INGRESO']]
        ing = ing.date() if isinstance(ing, dt.datetime) else cut
        y = cut.year if (cut.month, cut.day) >= (ing.month, ing.day) else cut.year - 1
        fig = r[C['FECHA DE INGRESO GRUPO']]
        plain[dni] = dict(
            n=r[C['APELLIDOS Y NOMBRES']], i=ing.strftime('%d/%m/%Y'), py=max(y, ing.year),
            rg=r[C['RIESGO A VENCER']] or 'NO', pr=r[C['PROGRAMAR DIAS PENDIENTES']] or '',
            pe=round(g('DIAS CRITICOS') + g('DIAS PNDTS')), tr=round(g('DIAS TRUNCOS')), gz=goz.get(cod, []),
            ig=fig.strftime('%d/%m/%Y') if isinstance(fig, dt.datetime) else '', ts=round(g('TIEMPO DE SERVICIO'), 2),
            ap=g('AHORRO COMPARTIDO DE LO QUE PODRA SER'), aa=g('AHORRO COMPARTIDO ACTUAL'))
    fallar_si_errores()
    gy = max(fechas).year if fechas else cut.year
    fy = [f for f in fechas if f.year == gy]
    meta = dict(iter=ITER, n=len(plain), saldo=cut.strftime('%d/%m/%Y'),
                corte=corte.strftime('%d/%m/%Y') if corte else '', gy=gy,
                gdesde=MESES[min(fy).month - 1] if fy else '', ghasta=MESES[max(fy).month - 1] if fy else '')
    # Huella del contenido: si no cambió nada, no se vuelve a publicar
    huella = hashlib.sha256(json.dumps([meta, plain], sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()
    vfile = os.path.join(os.path.dirname(os.path.abspath(out)), 'data.version')
    if os.path.exists(out) and os.path.exists(vfile) and open(vfile).read().strip() == huella:
        print('Sin cambios en los datos'); return
    salt = os.urandom(16); recs = {}
    for dni, rec in plain.items():
        key = hashlib.pbkdf2_hmac('sha256', dni.encode(), salt, ITER)
        iv = os.urandom(12)
        ct = AESGCM(key).encrypt(iv, json.dumps(rec, ensure_ascii=False).encode(), None)
        recs[hashlib.sha256(key).hexdigest()[:24]] = base64.b64encode(iv + ct).decode()
    meta['salt'] = base64.b64encode(salt).decode()
    with open(out, 'w', encoding='utf-8') as f:
        f.write('const META=' + json.dumps(meta, ensure_ascii=False) + ';\nconst DATA=' + json.dumps(recs, separators=(',', ':')) + ';\n')
    open(vfile, 'w').write(huella + '\n')
    print(f'data.js generado: {len(recs)} trabajadores, saldo al {meta["saldo"]}')

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
