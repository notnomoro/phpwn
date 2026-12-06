# Changelog

## [1.0.0] - 2026-12-06

Primera publicación. phpwn toma la cadena de
[php2shell](https://github.com/notnomoro/php2shell) 1.2.0 y la rehace como
paquete: módulos pequeños, `pip install`, y una capa de post-explotación que
antes no existía.

### La cadena (heredada)

- Envenenado de `session.upload_progress` → LFI → RCE, con nonce y base64.
- `diagnose`: matriz parámetro a parámetro; `confirmed` solo con lectura real
  (`/etc/passwd` o `php://filter`).
- Stub persistente junto a las sesiones, shell interactiva, `scan` con
  hilos, fallback de log poisoning, evidencia por objetivo, salida JSON.
- Huella de framework (Laravel, Symfony, WordPress, Drupal, CodeIgniter,
  CakePHP), `--where query|post|cookie`, `--inject`, `--save-path`,
  `--save-depth`, `--rate`, `--dry-run`, `--clean`.

### Añadido

- **Paquete pip**: `pip install .` deja el comando `phpwn`; el repo se parte
  en módulos (`http`, `recon`, `discovery`, `payloads`, `chain`, `listener`,
  `pipelines`, `output`, `cli`).
- **`--proxy`**: todo el tráfico por Burp/ZAP; la carrera en crudo y la sonda
  de sesión tunelan con CONNECT.
- **`--php` / `--php-file`**: eval de PHP puro en vez de `system()`. El stub
  pasa a tener dos ganchos (`c` para comandos, `p` para eval) y se verifica
  por `p`, así que `disable_functions` ya no cierra la puerta.
- **`revshell`**: listener incorporado y variantes al estilo revshells.com
  (`bash`, `sh`, `php`, `nc-mkfifo`, `nc -e`, `busybox-nc`, `socat`,
  `python3`, `python`, `perl`, `powershell`) disparadas en orden hasta que
  una conecta; la variante `php` casi siempre existe, porque el objetivo ya
  corre PHP. **`listen`**: el listener suelto, estilo netcat.
- **Shell con órdenes de post-explotación**: `.php`, `.upload`, `.download`,
  `.tty`, además de `.info` y `.cleanup`.
- **Objetivos Windows**: confirmación con `C:/Windows/win.ini` y `boot.ini`,
  detección de OS por cabeceras y rutas de sesión de Windows primero cuando
  toca.
- **Interfaz de cadena**: marcas de tiempo `[mm:ss.d]`, fases numeradas
  (`01 DISCOVER`, `02 POISON`, `03 EXECUTE`), barra de progreso en vivo
  durante la ventana y separador decorativo antes del resultado.
- **`--param-wordlist`**: tus propios candidatos a parámetro.
- **`--no-icons`**: etiquetas ASCII para consolas sin UTF-8 (y detección
  automática por encoding). Colores activados también en la consola de
  Windows (VT processing).
- **`summary.md`** en la evidencia: fragmento markdown listo para el informe.
- **Laboratorio `hardened`** (puerto 8185): `disable_functions` apaga las
  seis funciones de shell; la prueba de que `--php` y el gancho `p` funcionan.
- **Scripts para Windows**: `scripts/lab-up.ps1` y `scripts/lab-down.ps1`.
- **Capturas SVG**: `scripts/render-term.py` convierte transcripciones ANSI
  (con `␛` visible) en SVG autocontenidos para el README.
- 68 pruebas (`unittest`), incluidos el proxy CONNECT y los payloads.

[1.0.0]: https://github.com/notnomoro/phpwn/releases/tag/v1.0.0
