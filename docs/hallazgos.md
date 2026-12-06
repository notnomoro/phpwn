# Lo que salió mal en campo

Esta herramienta nace de una prueba real contra la API de una universidad:
`apibutaca.udg.mx`, un Laravel sobre PHP 7.3.33 con el debug encendido. El
objetivo era otro (la web, no la API), pero la API era el único host del
alcance con PHP accesible.

## Lo que pasó

| Paso | Resultado |
|---|---|
| `probe` | `vulnerable`, «EOL branch, no fix was released», sin más |
| Parámetros | Elegidos del HTML: `family`, `display`, `page` |
| Carrera | 20 ventanas, ~60 s, todos los parámetros |
| Resultado | `rce: false`, `error: no command output` |
| Bytes de salida | 17 KB idénticos en cada `GET`, también con `/etc/passwd` |

El veredicto `vulnerable` solo miraba la versión. La herramienta de entonces
no tenía forma de decir «este PHP está desactualizado, pero aquí no hay dónde
incluir». La carrera se disparó igual y gastó el presupuesto de peticiones de
un límite de 60/min.

## Lo que se aprendió del objetivo

- Es un front controller: la raíz es una página Laravel. `?page=` no llega a
  un `include()`. Todos los candidatos devolvían el mismo cuerpo de 17 KB.
- El reset de contraseña sí usa un parámetro (`username`) y llama por dentro
  a otra API con Guzzle; `curl_exec` deshabilitado no afecta.
- La subida de foto revalida la imagen y renombra: un `.php` devolvía 422 y
  `/storage` lo sirve estático. Subir no da shell.
- Los endpoints de escritura iban sin token, pero el panel web seguía
  cerrado por rol + `activo = 0`. Nada de eso es la cadena de este toolkit.
- `perfil/{id}` inexistente da 500, no 404: un oráculo de enumeración con
  MySQL casteando el parámetro. Tampoco es la cadena.

Ninguno de esos caminos salva la carrera si no hay `include()`. La conclusión
fue la misma: antes de la ventana, comprobar el sink.

## Lo que cambió en el código

| Antes | Ahora |
|---|---|
| Elegía un parámetro y disparaba | `diagnose` clasifica cada candidato antes |
| `probe` devolvía 0 con PHP viejo | Devuelve 0 solo con `confirmed`/`reactive`, 1 con `none` |
| Un cuerpo distinto era «reacciona» | `confirmed` exige leer `/etc/passwd`, `php://filter` o `win.ini` |
| Sin pistas al fallar | Framework detectado y tres pistas concretas |
| Sin control de ritmo | `RateLimiter` compartido, `Retry-After` en 429, backoff en 5xx |
| Sin `save_path` explícito | `--save-path` y `--save-depth` |
| `upload_progress` Off se ignoraba | Se corta antes de la carrera |
| `disable_functions`/`open_basedir` invisibles | Se leen de `phpinfo` y avisan; `--php` salta el bloqueo |
| Sin forma de ver lo que se manda | `--dry-run`, y `--proxy` para verlo todo en Burp |

La salida de `diagnose` contra ese host es la captura
[sin-sink.svg](screenshots/sin-sink.svg): PHP 7.3.33, framework Laravel
detectado por `xsrf-token`, `no sink found` y las pistas que se siguieron a
mano.

## Lo que no cambió

La cadena sigue siendo la misma: `session.upload_progress`, LFI, base64,
nonce, stub. Lo que fallaba no era el protocolo, era decidir *cuándo*
lanzarlo y *dónde* mirar. Un objetivo con `include($_GET['page'])` sigue
entrando en segundos — ver [exploit.svg](screenshots/exploit.svg).

## Reproducirlo

El servicio `no-lfi` del laboratorio es el mismo caso, en pequeño:

```bash
scripts/lab-up.sh no-lfi
python3 phpwn.py diagnose http://127.0.0.1:8183/ --max-params 6
# sink: no sink found, con pistas, sin carrera
```
