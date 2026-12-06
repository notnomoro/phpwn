# Arquitectura

Un paquete de Python con módulos pequeños y un lanzador. Sin dependencias,
sin build, sin servicio.

```
phpwn.py                   lanzador: mete src/ en sys.path y llama a main()
src/phpwn/
├── __init__.py            versión
├── __main__.py            python -m phpwn
├── cli.py                 argparse, subcomandos, paneles de salida
├── output.py              color, iconos (con fallback ASCII), banner, Log
├── models.py              Target, Options, Result y listas de conocimiento
├── http.py                HttpClient, RateLimiter, sockets y túnel CONNECT
├── recon.py               huella: versión de PHP, OS, phpinfo, upload_progress
├── discovery.py           clasificación del sink y pistas de framework
├── payloads.py            bloques PHP, stub, reverse shells, transferencias
├── chain.py               Uploader, carrera, poller, stub, log poisoning
├── listener.py            listener de reverse shells (socket crudo)
└── pipelines.py           prepare() y run_exploit(), summary.md
tests/                     unittest; HTTP y proxy con servidores de la stdlib
lab/                       docker compose: normal, cleanup Off, request,
                           sin sink y hardened (disable_functions)
scripts/                   laboratorio (sh y ps1), pruebas, capturas
docs/                      instalación, comandos, protocolo, límites
```

## Módulos

| Módulo | Responsabilidad |
|---|---|
| `output` | ANSI, degradado truecolor, iconos Unicode/ASCII, logger con cerrojo |
| `models` | Datos puros: objetivo, opciones, resultado; sin red |
| `http` | Una sola puerta de red: cabeceras, timeout, `RateLimiter` compartido, reintentos con `Retry-After`, proxy |
| `recon` | Servidor, versión de PHP, OS, `phpinfo`, heurística de `upload_progress` |
| `discovery` | Baseline de tres lecturas, matriz de parámetros, veredicto `confirmed`/`reactive`/`ignored`/`unknown` |
| `payloads` | Todo lo que viaja en base64: bloques, stub, variantes de shell, trozos de fichero |
| `chain` | Ventana de envenenado, poller con hilos, extracción por nonce, stub, transferencias, log poisoning |
| `listener` | Bind, accept con timeout y sesión cruda bidireccional |
| `pipelines` | Los dos flujos que reutilizan los subcomandos: `prepare` y `run_exploit` |
| `cli` | Parsers, validación de opciones y presentación de resultados |

El flujo va en una dirección: `cli` → `pipelines` → `recon`/`discovery` →
`chain` → `http`/`payloads`, con `models` y `output` debajo de todos. Sin
ciclos: por eso el antiguo «import local para romper el ciclo» desapareció.

## Por qué el HTTP está centralizado

Todo pasa por `HttpClient.request`. Así el límite de ritmo, los reintentos,
el timeout y el proxy son una propiedad del cliente y no de cada bucle. Un
cambio en el ritmo no hay que replicarlo en el poller, el descubrimiento y la
huella.

Lo que no puede ir por `urllib` — el multipart lento de la carrera y la
sonda de `upload_progress` — va por `open_socket`, que sabe hacer CONNECT
cuando hay `--proxy`. Regla: si una petición no pasa por uno de esos dos
sitios, es un bug.

`RateLimiter` es un token bucket con un cerrojo: reserva el hueco antes de
dormir, de modo que N hilos no se despiertan a la vez.

## Flujo de un exploit

1. `prepare()`: huella y `discover_lfi()`. Si no hay sink, termina.
2. `Chain.configure()`: parámetros y plantillas de ruta de sesión ordenadas
   (Windows primero si la huella lo indica).
3. `run()` / `run_php()`: N ventanas; en cada una un hilo sube lento y varios
   leen la ruta de sesión.
4. Marcadores encontrados: `plant_stub()` escribe el stub y lo verifica por
   el gancho `p`; `exec_stub*` lo usa para el resto de comandos.
5. `result.json`, `meta.json` y `summary.md` en la evidencia.

## Estados del resultado

`Result.sink` es `confirmed`, `reactive`, `none` o `unknown`. `rce` solo pasa
a `True` con salida real entre marcadores. La salida en texto y el JSON
enseñan `sink` para que «PHP desactualizado» no se confunda con «explotable».

## Evidencia

Un directorio por objetivo y ejecución. `requests.log` guarda método, URL,
código y tamaño; los cuerpos no. `meta.json` y `result.json` guardan el
resultado estructurado, y `summary.md` es el fragmento listo para el informe
de la auditoría. `--no-evidence` lo desactiva y `-o` cambia la raíz.
