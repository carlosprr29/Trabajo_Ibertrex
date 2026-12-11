#!/usr/bin/env python3
"""Verifica los triajes guardados en datos/resultados/ contra la verdad de referencia.

Para cada ejecución comprueba:
  - aciertos: IP cuyo "tipo" coincide con ia/verdad.json;
  - omitidas: IP del resumen que el modelo no incluyó; inventadas: IP que no estaban;
  - cifras y direcciones no respaldadas: números o IP que aparecen en la respuesta
    del modelo pero no en el resumen ni en las instrucciones (posibles alucinaciones).
Las afirmaciones falsas que no son cifras (por ejemplo, decir mal qué significa un
estado de Zeek) no se detectan aquí: hay que revisarlas leyendo las respuestas.

Como referencia sin IA, aplica también una regla fija al mismo resumen (la de
regla_simple) y la puntúa igual que al modelo.

Escribe datos/resultados/verificacion.csv y muestra el resumen por versión de instrucciones.
"""
import collections, csv, glob, json, os, re

DATOS = os.environ.get("DATOS", "/datos")
VERDAD = {k: v for k, v in json.load(open(os.path.join(os.path.dirname(__file__), "verdad.json"),
                                          encoding="utf-8")).items() if not k.startswith("_")}
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b")
NUM = re.compile(r"\d+(?:[.,:]\d+)*")


UMBRAL_PUERTOS = 20   # el mismo umbral que usa scripts/deteccion-zeek.sh


def regla_simple(resumen):
    """Clasificación sin IA a partir de los datos de Zeek del resumen:
    muchos puertos y mayoría de conexiones sin respuesta o rechazadas -> escaneo;
    pocos puertos y mayoría de conexiones completas -> falso positivo; si no, otro."""
    tipos, ip = {}, None
    for linea in resumen.splitlines():
        m = re.match(r"IP de origen (\S+):", linea)
        if m:
            ip = m.group(1)
            tipos[ip] = "otro"
            puertos, estados = 0, {}
        elif ip and "puertos distintos" in linea:
            puertos = int(re.search(r"(\d+) puertos distintos", linea).group(1))
        elif ip and linea.startswith("- Estados de conexión"):
            estados = {k: int(v) for k, v in re.findall(r"(\w+) (\d+)", linea.split(":", 1)[1])}
        if ip:
            total = sum(estados.values()) or 1
            fallidas = estados.get("S0", 0) + estados.get("REJ", 0)
            if puertos >= UMBRAL_PUERTOS and fallidas / total > 0.5:
                tipos[ip] = "escaneo"
            elif puertos < UMBRAL_PUERTOS and estados.get("SF", 0) / total > 0.5:
                tipos[ip] = "falso_positivo"
    return tipos


def no_respaldadas(texto, fuente):
    """Cifras e IP de la respuesta que no están en el resumen ni en las instrucciones.
    Una hora recortada (09:02:11 frente a 09:02:11.511) cuenta como respaldada."""
    ips_fuente = set(IP.findall(fuente))
    nums_fuente = set(NUM.findall(IP.sub(" ", fuente)))
    malas = {ip for ip in IP.findall(texto) if ip not in ips_fuente}
    for n in NUM.findall(IP.sub(" ", texto)):
        if n not in nums_fuente and not any(f.startswith(n + ".") or f.startswith(n + ":") for f in nums_fuente):
            malas.add(n)
    return sorted(malas)


filas = []
for ruta in sorted(glob.glob(f"{DATOS}/resultados/triaje-*.json")):
    d = json.load(open(ruta, encoding="utf-8"))
    t = d.get("triaje") or {}
    fuente = d["resumen"] + "\n" + d["instrucciones"]
    ips = d["ips_resumen"]
    tipos = {i.get("ip"): i.get("tipo") for i in t.get("incidentes", [])}
    evaluables = [ip for ip in ips if ip in VERDAD]
    aciertos = [ip for ip in evaluables if tipos.get(ip) == VERDAD[ip]]
    texto = json.dumps(t, ensure_ascii=False)
    st = d["estadisticas"]
    filas.append({
        "fichero": os.path.basename(ruta), "prompt": d.get("prompt", "v1"), "modelo": d["modelo"],
        "json_valido": bool(d.get("triaje")),
        "aciertos": len(aciertos), "evaluables": len(evaluables),
        **{f"tipo_{ip}": tipos.get(ip, "-") for ip in VERDAD},
        "omitidas": " ".join(ip for ip in ips if ip not in tipos),
        "inventadas": " ".join(ip for ip in tipos if ip not in ips),
        "no_respaldadas": " ".join(no_respaldadas(texto, fuente)),
        "tokens_leidos": st.get("prompt_eval_count"), "tokens_generados": st.get("eval_count"),
        "segundos": round((st.get("total_duration") or 0) / 1e9, 1)})

if not filas:
    raise SystemExit("[verificar] no hay triajes en datos/resultados/")

# La regla, una vez por cada resumen distinto (todas las ejecuciones del experimento usan el mismo).
resumenes = {}
for ruta in sorted(glob.glob(f"{DATOS}/resultados/triaje-*.json")):
    d = json.load(open(ruta, encoding="utf-8"))
    resumenes.setdefault(d["resumen"], d["ips_resumen"])
for n, (resumen, ips) in enumerate(resumenes.items(), 1):
    tipos = regla_simple(resumen)
    evaluables = [ip for ip in ips if ip in VERDAD]
    filas.append({
        "fichero": f"regla-simple-resumen{n}", "prompt": "regla sin IA", "modelo": "-", "json_valido": True,
        "aciertos": sum(tipos.get(ip) == VERDAD[ip] for ip in evaluables), "evaluables": len(evaluables),
        **{f"tipo_{ip}": tipos.get(ip, "-") for ip in VERDAD},
        "omitidas": "", "inventadas": "", "no_respaldadas": "",
        "tokens_leidos": 0, "tokens_generados": 0, "segundos": 0})

with open(f"{DATOS}/resultados/verificacion.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(filas[0]))
    w.writeheader(), w.writerows(filas)

for fl in filas:
    print(f"{fl['fichero']}: {fl['aciertos']}/{fl['evaluables']} aciertos | "
          + " ".join(f"{ip.split('.')[-1]}={fl['tipo_' + ip]}" for ip in VERDAD)
          + f" | no respaldadas: {fl['no_respaldadas'] or '-'} | {fl['segundos']} s")

print("\nPor versión de instrucciones:")
grupos = collections.defaultdict(list)
for fl in filas:
    grupos[fl["prompt"]].append(fl)
for v, g in sorted(grupos.items()):
    ac, ev = sum(x["aciertos"] for x in g), sum(x["evaluables"] for x in g)
    por_ip = {ip: sum(x["tipo_" + ip] == VERDAD[ip] for x in g) for ip in VERDAD}
    aluc = sum(bool(x["no_respaldadas"]) for x in g)
    seg = sum(x["segundos"] for x in g) / len(g)
    print(f"  {v}: {len(g)} ejecuciones, {ac}/{ev} tipos correctos ({100 * ac / max(ev, 1):.0f} %); "
          + ", ".join(f".{ip.split('.')[-1]} {n}/{len(g)}" for ip, n in por_ip.items())
          + f"; ejecuciones con datos no respaldados: {aluc}; media {seg:.0f} s")
print(f"\n[verificar] detalle en datos/resultados/verificacion.csv")
