# Aviso de seguridad

phpwn ejecuta peticiones contra sistemas ajenos. Esta página explica qué
manda, qué deja escrito y cómo retirarlo.

## Qué hace en el objetivo

| Momento | Escritura | Queda tras salir |
|---|---|---|
| `diagnose` / `probe` | Nada, solo `GET` (y un `POST` multipart a la URL base) | Nada |
| `exploit` / `shell` | Fichero de sesión envenenado y `phpwn_<hex>.php` junto a las sesiones | El stub, hasta que lo borres, uses `.cleanup` o `--clean` |
| `revshell` | Lo anterior más un proceso que llama a tu listener | El proceso, hasta que salga o lo mates |
| Fallback de log | Una línea en el access log con el bloque PHP | La línea |

El stub responde a dos ganchos: `c` ejecuta `system(base64_decode(...))` y
`p` evalúa PHP. No instala nada, no toca `.htaccess` ni `.user.ini`.

## Retirar lo plantado

```bash
# desde la propia shell
rm -f /ruta/al/phpwn_xxxxxxxx.php
```

O `exploit --clean`, que lo borra al terminar, o `.cleanup` dentro de la
shell. Los ficheros `sess_*` los barre PHP según `session.gc_maxlifetime`; no
hace falta tocarlos. Las reverse shells se cierran con `exit` en la sesión; si
quedó un `nohup` huérfano, hay que matarlo en el objetivo.

## Alcance y ritmo

- No hay lista de objetivos incorporada: mandas un host o un fichero y el
  toolkit no sale de ahí.
- `--rate N` limita a N peticiones por minuto; el valor por defecto no limita.
  En producción conviene `--rate 60` o menos.
- `scan` abre un hilo por objetivo (`-w`), no por petición.

## Datos en la evidencia

Cada objetivo escribe en `evidence/phpwn/<host>_<puerto>_<fecha>_<id>/` las
peticiones (`requests.log`), la huella (`meta.json`), el resultado
(`result.json`) y el resumen (`summary.md`). Ahí pueden ir rutas internas,
versiones y salida de comandos. `evidence/` está en `.gitignore`.

`requests.log` guarda los `Set-Cookie` y las rutas, no los cuerpos completos.

## Secretos del CLI

`phpwn` no maneja credenciales. No hay token ni fichero de configuración con
contraseñas, así que no hay nada que rotar entre ejecuciones.

## Reportar un fallo

Abre un [issue](https://github.com/notnomoro/phpwn/issues) con la versión
(`phpwn --version`), el comando, la salida de `diagnose -v` y el entorno. No
pegues tokens de sesión ni salida que contenga datos del cliente.
