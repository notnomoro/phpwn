# Alcance y permiso

phpwn escribe y ejecuta en el objetivo. Antes de apuntarlo a algo, ten claro
que puedes.

## Qué toca

| Comando | Peticiones | Escritura |
|---|---|---|
| `diagnose`, `probe` | `GET` y un `POST` multipart | Ninguna |
| `exploit` | La anterior más la carrera | Fichero de sesión y stub |
| `shell` | Una por orden | Stub (se queda hasta que salgas o uses `.cleanup`) |
| `revshell` | La cadena más una por variante | Stub y un proceso que te llama |
| `scan` | Lo mismo por host, en paralelo | Igual que `exploit` si se usa `--exploit` |

No hay fuerza bruta de credenciales, ni explotación de base de datos, ni
cambios de configuración. Si el objetivo tiene un WAF, la carrera se verá
como decenas de `GET` seguidos: avisa si el cliente mira los logs. Con
`--proxy` todas las peticiones quedan grabadas en Burp/ZAP, útil para el
anexo de evidencia.

## Permiso

- Host propio: adelante.
- Bug bounty: comprueba que el programa admite «ejecución de comandos» y que
  el host está en la lista. Muchos excluyen APIs o entornos de producción.
- Cliente: por escrito, con ventana horaria y un contacto para cortar en
  caliente.
- Laboratorio: los contenedores de `lab/` son tuyos y se pueden borrar sin
  consecuencias.

## Antes de empezar

1. Apunta el alcance y la hora de inicio.
2. Elige un ritmo. `--rate 60` o menos para producción.
3. Guarda la evidencia con `-o` fuera del repo si publicas el toolkit.
4. Decide qué harás con el stub al terminar (`--clean`, `.cleanup`, `rm`).

## Al terminar

- Borra los stubs. Los `sess_*` los recicla PHP solo.
- Cierra las reverse shells y mata los procesos `nohup` que dejaste.
- Di qué has ejecutado y en qué rutas, aunque sea un `id`. El `summary.md`
  de la evidencia está pensado para eso.
- Si el cliente trabaja con un límite de peticiones, deja la ventana de la
  prueba en el informe: los `GET` en ráfaga son de `diagnose` y del poller.

Esto no es asesoramiento legal. Si dudas, pregunta antes de disparar.
