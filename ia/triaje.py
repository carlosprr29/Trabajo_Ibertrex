#!/usr/bin/env python3
"""Triaje de alertas con un LLM local (Ollama).

1. Resume, sin IA, las alertas de Suricata de una ventana de tiempo, agrupadas
   por IP de origen, y les añade el contexto de Zeek (destinos y puertos que
   tocó cada IP en esa ventana).
2. Pasa ese resumen al LLM con unas reglas fijas y le pide el triaje en JSON.
3. Guarda en datos/resultados/ el resumen, el prompt, la respuesta y las
   estadísticas (tokens y tiempos), para verificarlo después.

Solo usa la biblioteca estándar de Python.

Uso:
  triaje.py                      últimos 60 minutos
  triaje.py --ultimos 20         últimos 20 minutos
  triaje.py --desde 2026-12-11T09:00 --hasta 2026-12-11T09:30   (UTC)
  triaje.py --solo-resumen       muestra el resumen y no llama al LLM
  triaje.py --prompt v2 --repeticiones 5   repite el triaje 5 veces con las instrucciones v2
"""
import argparse, collections, datetime as dt, json, os, sys, time, urllib.request

OLLAMA = os.environ.get("OLLAMA_URL", "http://ollama:11434")
MODELO = os.environ.get("OLLAMA_MODELO", "qwen3:4b-instruct-2507-q4_K_M")
DATOS = os.environ.get("DATOS", "/datos")
EVE = f"{DATOS}/suricata/eve.json"
ZEEK = [f"{DATOS}/zeek/conn.log", f"{DATOS}/zeek-lan/conn.log"]
SALIDA = f"{DATOS}/resultados"
UTC = dt.timezone.utc

BASE = """Eres analista de seguridad de Ibertex Logística. Haces el triaje de las alertas de red.
Redes: 192.168.50.0/24 sede central, 192.168.70.0/24 delegación, 192.168.20.0/24 DMZ (Apache 192.168.20.10, centralita VoIP 192.168.20.11).
Reglas:
- Usa solo los datos del resumen. No inventes IP, cifras, horas ni ataques.
- Haz una entrada por cada IP de origen del resumen, sin omitir ninguna.
- tipo: "escaneo" (reconocimiento de puertos o equipos), "falso_positivo" (tráfico legítimo que disparó una regla), "posible_señuelo" (IP que puede estar falsificada por otro atacante) u "otro".
- gravedad: "alta", "media" o "baja".
- justificacion: una o dos frases en español que citen los datos concretos en los que te basas.
- recomendacion: una acción concreta en español.
- resumen_general: dos o tres frases en español sobre lo que está pasando en conjunto."""

# v2 = v1 + el conocimiento que tendría un analista: qué significa cada estado de
# Zeek, cuándo salta la regla de Suricata y cómo se ve un escaneo con señuelos.
# No dice qué IP es qué: eso lo tiene que deducir el modelo de los datos.
CONTEXTO = """
Contexto para interpretar los datos:
- La regla 'Posible escaneo TCP (SYN)' salta cuando una IP envía 20 paquetes SYN en 10 segundos, vayan al puerto que vayan. Un navegador que abre muchas conexiones a la vez a una web también la dispara.
- Estados de conexión de Zeek: S0 = se envió SYN y no hubo respuesta; REJ = el destino rechazó la conexión; SF = conexión establecida y cerrada con normalidad; S1 = establecida y no cerrada; OTH = no se vio el inicio de la conexión; RSTO / RSTRH = cerrada o rechazada con un reset.
- Un escaneo toca muchos puertos o equipos y deja sobre todo conexiones S0 o REJ. El tráfico normal usa pocos puertos y deja conexiones SF.
- En un escaneo con señuelos (nmap -D), el atacante envía también paquetes con IP de origen falsificadas: esas IP aparecen alertadas a la vez que el atacante y con el mismo patrón de puertos, aunque no hayan enviado nada."""

INSTRUCCIONES = {"v1": BASE, "v2": BASE + CONTEXTO}

ESQUEMA = {
    "type": "object",
    "properties": {
        "incidentes": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "ip": {"type": "string"},
                "tipo": {"type": "string", "enum": ["escaneo", "falso_positivo", "posible_señuelo", "otro"]},
                "gravedad": {"type": "string", "enum": ["alta", "media", "baja"]},
                "justificacion": {"type": "string"},
                "recomendacion": {"type": "string"}},
            "required": ["ip", "tipo", "gravedad", "justificacion", "recomendacion"]}},
        "resumen_general": {"type": "string"}},
    "required": ["incidentes", "resumen_general"]}


def ventana(a):
    if a.desde:
        ini = dt.datetime.fromisoformat(a.desde).replace(tzinfo=UTC)
        fin = dt.datetime.fromisoformat(a.hasta).replace(tzinfo=UTC) if a.hasta else dt.datetime.now(UTC)
    else:
        fin = dt.datetime.now(UTC)
        ini = fin - dt.timedelta(minutes=a.ultimos)
    return ini, fin


def hora(t):
    return t.astimezone(UTC).strftime("%H:%M:%S.%f")[:-3]


def leer_alertas(ini, fin):
    alertas = []
    with open(EVE, encoding="utf-8") as f:
        for linea in f:
            if '"event_type":"alert"' not in linea:
                continue
            ev = json.loads(linea)
            t = dt.datetime.strptime(ev["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
            if ini <= t <= fin:
                alertas.append((t, ev))
    return alertas


def leer_zeek(ini, fin, ips):
    """Por cada IP de origen: conexiones, destinos y puertos distintos y estados TCP."""
    vistos = {ip: {"conex": 0, "destinos": set(), "puertos": set(), "estados": collections.Counter()} for ip in ips}
    ya = collections.defaultdict(list)   # (origen, puerto origen, destino, puerto, protocolo) -> horas vistas
    for ruta in ZEEK:
        if not os.path.exists(ruta):
            continue
        with open(ruta, encoding="utf-8") as f:
            for linea in f:
                if not linea.startswith("{"):
                    continue
                c = json.loads(linea)
                t = dt.datetime.fromtimestamp(c["ts"], UTC)
                o = c.get("id.orig_h")
                if o not in vistos or not ini <= t <= fin:
                    continue
                d, p, pr = c.get("id.resp_h"), c.get("id.resp_p"), c.get("proto")
                # El tráfico de la sede central hacia la DMZ lo ven los dos sensores. Es la
                # misma conexión si coinciden los dos extremos (con el puerto de origen) y
                # empieza con menos de 1 s de diferencia.
                clave = (o, c.get("id.orig_p"), d, p, pr)
                if any(abs(c["ts"] - t0) < 1 for t0 in ya[clave]):
                    continue
                ya[clave].append(c["ts"])
                vistos[o]["conex"] += 1
                vistos[o]["destinos"].add(d)
                vistos[o]["puertos"].add((p, pr))
                vistos[o]["estados"][c.get("conn_state", "?")] += 1
    return vistos


def resumir(ini, fin):
    alertas = leer_alertas(ini, fin)
    por_ip = collections.defaultdict(list)
    for t, ev in alertas:
        por_ip[ev["src_ip"]].append((t, ev))
    zeek = leer_zeek(ini, fin, por_ip.keys())
    lineas = [f"Ventana analizada: {ini:%Y-%m-%d %H:%M:%S} a {fin:%H:%M:%S} UTC. "
              f"Alertas de Suricata: {len(alertas)}, de {len(por_ip)} IP de origen."]
    for ip, lista in sorted(por_ip.items(), key=lambda x: -len(x[1])):
        firmas = collections.Counter((e["alert"]["signature"], e["alert"]["severity"]) for _, e in lista)
        destinos = sorted({e["dest_ip"] for _, e in lista})
        z = zeek[ip]
        lineas.append(f"\nIP de origen {ip}:")
        for (firma, prio), n in firmas.most_common():
            lineas.append(f"- {n} alerta(s) '{firma}' (prioridad {prio})")
        lineas.append(f"- Primera alerta {hora(lista[0][0])}, última {hora(lista[-1][0])}")
        lineas.append(f"- Destinos en las alertas: {', '.join(destinos)}")
        lineas.append(f"- Zeek en la misma ventana: {z['conex']} conexiones, {len(z['destinos'])} destinos distintos, "
                      f"{len(z['puertos'])} puertos distintos")
        if z["estados"]:
            lineas.append("- Estados de conexión en Zeek: " +
                          ", ".join(f"{s} {n}" for s, n in z["estados"].most_common(4)))
    return "\n".join(lineas), sorted(por_ip)


def llamar(ruta, cuerpo=None, timeout=900):
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
    req = urllib.request.Request(OLLAMA + ruta, data=datos, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def asegurar_modelo():
    for _ in range(60):                       # Ollama puede estar arrancando
        try:
            modelos = [m["name"] for m in llamar("/api/tags", timeout=5)["models"]]
            break
        except OSError:
            time.sleep(2)
    else:
        sys.exit(f"[triaje] no se puede conectar con Ollama en {OLLAMA}")
    if MODELO not in modelos:
        print(f"[triaje] descargando {MODELO} (solo la primera vez)...", flush=True)
        llamar("/api/pull", {"model": MODELO, "stream": False}, timeout=3600)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ultimos", type=int, default=60, help="minutos hacia atrás (por defecto 60)")
    p.add_argument("--desde"), p.add_argument("--hasta")
    p.add_argument("--solo-resumen", action="store_true")
    p.add_argument("--prompt", choices=sorted(INSTRUCCIONES), default="v1", help="versión de las instrucciones")
    p.add_argument("--repeticiones", type=int, default=1)
    a = p.parse_args()

    ini, fin = ventana(a)
    resumen, ips = resumir(ini, fin)
    print(resumen, flush=True)
    if a.solo_resumen:
        return
    if not ips:
        sys.exit("[triaje] no hay alertas en esa ventana")

    asegurar_modelo()
    for n in range(1, a.repeticiones + 1):
        triar(a.prompt, resumen, ips, ini, fin, n, a.repeticiones)


def triar(version, resumen, ips, ini, fin, n, total):
    print(f"\n[triaje] {n}/{total}: consultando a {MODELO} con las instrucciones {version}...", flush=True)
    peticion = {"model": MODELO, "stream": False, "format": ESQUEMA,
                "messages": [{"role": "system", "content": INSTRUCCIONES[version]},
                             {"role": "user", "content": "Resumen de alertas:\n" + resumen}]}
    r = llamar("/api/chat", peticion)
    texto = r["message"]["content"]
    try:
        triaje = json.loads(texto)
    except json.JSONDecodeError:
        triaje = None
    stats = {k: r.get(k) for k in ("total_duration", "load_duration", "prompt_eval_count",
                                   "prompt_eval_duration", "eval_count", "eval_duration")}
    print(json.dumps(triaje, ensure_ascii=False, indent=2) if triaje else texto)
    seg = (stats["total_duration"] or 0) / 1e9
    print(f"\n[triaje] {stats['prompt_eval_count']} tokens leídos, {stats['eval_count']} generados, {seg:.1f} s")

    os.makedirs(SALIDA, exist_ok=True)
    nombre = f"{SALIDA}/triaje-{version}-{dt.datetime.now(UTC):%Y%m%dT%H%M%S}.json"
    with open(nombre, "w", encoding="utf-8") as f:
        json.dump({"modelo": MODELO, "prompt": version, "ventana": [ini.isoformat(), fin.isoformat()],
                   "ips_resumen": ips, "instrucciones": INSTRUCCIONES[version], "resumen": resumen,
                   "respuesta_texto": texto, "triaje": triaje, "estadisticas": stats},
                  f, ensure_ascii=False, indent=2)
    print(f"[triaje] guardado en {nombre.replace(DATOS, 'datos')}")


if __name__ == "__main__":
    main()
