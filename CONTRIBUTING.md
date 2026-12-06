# Contribuir

phpwn se mantiene en este repositorio. Los parches pequeños y los informes
con reproducción ayudan más que un cambio grande sin contexto.

## Antes de abrir un issue

- Comprueba que sigue pasando en la última versión y con el laboratorio de
  `lab/` (`docker compose up -d`, o el Apache de tu sistema si no tienes
  Docker).
- Adjunta la salida de `diagnose` con `-v`, no solo el error final.
- Indica PHP, servidor, sistema, si hay `phpinfo` expuesto y si la sesión
  persiste (`session.upload_progress.cleanup`).
- Si es un fallo del protocolo y no del parseo, di qué proxy, WAF o
  `disable_functions` hay por medio.

## Cambios de código

1. Haz fork y crea una rama desde `main`.
2. Sin dependencias: `python3 phpwn.py --help` debe funcionar en un Python
   3.9 limpio. Nada de `pip install` para el uso normal.
3. Añade la prueba en `tests/` antes del arreglo. Si toca el descubrimiento,
   usa un cliente falso como en `tests/test_discovery.py`; si toca HTTP o el
   proxy, levanta un servidor de la stdlib como en `tests/test_proxy.py`, no
   un host de internet.
4. `python3 -m unittest discover -s tests` y `python3 -m compileall src` en
   verde.
5. Un pull request contra `main`, con qué rompía y cómo se reproduce.

## Estilo

- Los textos del CLI y la documentación van en español; los nombres de
  código, en inglés.
- Solo biblioteca estándar. Si algo necesita una dependencia, justifícalo en
  el pull request.
- Nada de afirmar «vulnerable» sin una respuesta que lo demuestre. El
  veredicto `reactive` existe justo para no exagerar.
- Respeta el ritmo: cualquier bucle nuevo pasa por `HttpClient`, que ya
  aplica `--rate`, reintentos y proxy. Los sockets crudos pasan por
  `open_socket`, que sabe hacer CONNECT.
- Un módulo, una responsabilidad: si el cambio no encaja en ninguna, probablemente
  va en `payloads` (lo que viaja) o en `chain` (cómo se ejecuta).
