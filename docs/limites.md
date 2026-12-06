# Límites

Lo que la cadena no puede hacer y por qué. Casi todo lo de aquí salió de
usarla contra un objetivo real: una API Laravel que respondía y no tenía
ningún `include()`.

## No hay sink

El caso más común y el que más tiempo costaba cuando no había descubrimiento.

- **Routers**: Laravel, Symfony, Slim y cualquier front controller resuelven
  la ruta en `public/index.php`. `?page=x` no llega a ningún `include()` con
  la ruta: se ignora. `diagnose` lo dice como `none` y `exploit` no pierde la
  carrera.
- **Redirects**: un parámetro que provoca un 302 sí «reacciona», pero el
  cuerpo del redirect no es la inclusión. Sale `reactive` y la carrera puede
  fallar; es normal.
- **Vistas dinámicas**: un `?view=home` que traduce a `home.php` no lee rutas
  absolutas. Hay que buscar `--lfi-param file` o un `--inject` con la forma
  que espere el controlador.

Qué hacer cuando sale `none`:

| Pista | Por qué |
|---|---|
| `/_ignition/health-check` | Laravel con debug: RCE directo (CVE-2021-3129) en 7.4/8.0 |
| `/.env.bak`, `/.env.old` | Credenciales y `APP_DEBUG` |
| `/storage/logs/laravel.log` | Fallback de log si el fichero es público |
| Forzar un 422/405 | A veces el stack trace enseña el docroot |
| Subidas de tema/plugin | Solo si el CMS incluye la ruta subida; `/storage` de Laravel sirve estático, no ejecuta |
| `--param-wordlist` | El parámetro existe pero no está en la lista genérica: dale la tuya |

## Subidas que no ejecutan

Los `upload` del CMS guardan en `storage/app/public` y se sirven con
`X-Sendfile` o un enlace simbólico a `/storage`. Un `.php` ahí se descarga
como texto. La cadena no necesita subida, pero un `.php` subido tampoco
arregla nada por sí solo.

## El fichero de sesión no se alcanza

- `open_basedir` puede dejar `include('/var/lib/php/sessions/...')` fuera del
  árbol permitido. El aviso se muestra si `phpinfo` lo expone.
- `session.save_path` con `N;/ruta` crea subdirectorios. Se pasa con
  `--save-path /ruta --save-depth N`; adivinarlo a ciegas no escala.
- Repositorios de sesión distintos de ficheros (Redis, Memcached) rompen la
  cadena: no hay fichero que incluir.
- Permisos `0700` de la sesión no son problema si el usuario del servidor es
  el mismo; con `suexec` o FPM con otro usuario, sí.

## `disable_functions`

Si `system`, `exec` y compañía están apagados, el bloque de comando imprime
un error. La cadena sigue viva: `--php 'echo get_current_user();'`, el
gancho `p` del stub y `.php` en la shell trabajan con `eval`, que es
construcción del lenguaje y no se desactiva por `disable_functions`. El aviso
sale en la huella con la lista de funciones que detecta (normalmente seis:
`system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`).

Lo que sí puede romper `eval` es un hardening tipo Suhosin: en ese caso el
gancho `c` del stub queda como respaldo. Y `curl_exec` deshabilitado no
afecta a nada de esto.

## `cleanup = On`

Es el valor por defecto: el fichero de sesión desaparece al terminar la
petición. La ventana se controla con `--chunk-delay` y `--window`. Si el
objetivo es rápido y el enlace lento, suben los `--rounds` y el `--window`;
si es al revés, sobran.

`cleanup = Off` hace la carrera innecesaria y más fiable.

## Servidores que leen todo el cuerpo primero

El servidor embebido de PHP (`php -S`) lee el `multipart` completo antes de
ejecutar el script y, peor aún, su SAPI no escribe el progreso de subida: el
fichero de sesión no se envenena ni siquiera con `cleanup = Off`. La cadena
falla siempre ahí. Apache (`mod_php`) y FastCGI (nginx + php-cgi/FPM) sí
procesan la subida en streaming; con `fastcgi_request_buffering off`, nginx
incluido.

## Versiones

La matriz está en `FIXED_IN`. Las ramas sin arreglo (≤ 8.1) salen
`vulnerable`; una versión parcheada sale `patched` y aun así se intenta, por
si el `session.upload_progress` está forzado a `On` o hay `cleanup = Off`.

## Salida

- Un `include()` que además imprime HTML obliga a recortar entre marcadores.
  El nonce lo hace, pero si el comando imprime el nonce por casualidad hay
  ruido.
- Comandos interactivos (`nc`, `vi`, `top`) no funcionan bien por el stub: se
  pierde el TTY. Para eso está `revshell` con su listener incorporado, y
  `.tty` dentro de la shell explica cómo subir a un pty completo.

## Legal

La herramienta no comprueba el alcance. Si el objetivo no es tuyo, ten
permiso escrito: la cadena escribe ficheros (sesión y stub) y ejecuta
órdenes.
