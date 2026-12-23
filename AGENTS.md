# AGENTS

Este archivo aplica a todo el repositorio Mimosa. Úsalo como referencia rápida para ejecutar, contribuir y mantener coherencia en los cambios.

## Propósito y alcance
Mimosa es un núcleo de defensa para homelabs que coordina bloqueos temporales contra OPNsense o pfSense (pfrest). Aquí se documentan normas y atajos para cualquiera que toque el código o la infraestructura de este repo.

## Ejecución rápida
- Requisitos: Python 3.11+ recomendado.
- Instala dependencias: `pip install -r requirements.txt`.
- Arranca el servidor FastAPI: `uvicorn mimosa.web.app:app --reload`.
- UI por defecto: `http://localhost:8000` (dashboard) y `http://localhost:8000/admin` (gestión). La configuración de firewalls se persiste en `data/firewalls.json`.

## Despliegue con Docker Compose
1. Crea `.env` a partir de `env.example`. El contenedor sincroniza claves nuevas sin perder valores existentes.
2. Lanza servicios: `docker compose up --build -d`.
3. Usa `network_mode: host`; asegúrate de que el puerto 8000 esté libre. Datos persistidos en `./data`.
4. Watchtower en `docker-compose.yml` actualiza la imagen periódicamente; limita sus credenciales a esta pila.

## Configuración inicial y variables de entorno
- Variables `INITIAL_FIREWALL_*` permiten crear un firewall inicial automáticamente (usadas por la UI).
- Las credenciales de OPNsense o pfSense se leen del entorno (ver `env.example`).
- `MIMOSA_IP` crea el alias `mimosa_host` en el firewall para usarlo en reglas NAT/port forwards.

## Documentación de APIs
- OPNsense: https://docs.opnsense.org/development/api.html
- Documento de referencia local para la API de OPNsense: consulta `reference_docs/api-opnsense.md`.

## Convenciones de contribución
- Sigue el estilo Python del proyecto (módulos `mimosa/`); evita capturar excepciones en torno a imports.
- Commits: mensajes en modo imperativo y conciso. Incluye pruebas ejecutadas en la descripción del PR.
- Orden sugerido antes de abrir PR: lint/format (si aplica), tests relevantes y verificación manual del dashboard si el cambio afecta UI.

## Versionado
- La versión fuente vive en `version.json` en la raíz del repo. Cualquier cambio que modifique funcionalidad, UI, esquemas o dependencias debe actualizar este archivo.
- Incrementa la versión automáticamente según la naturaleza del cambio:
  - **Mayor** (X.y.z): cambios incompatibles o migraciones obligatorias.
  - **Menor** (x.Y.z): nuevas funcionalidades, pantallas o endpoints.
  - **Patch** (x.y.Z): correcciones, pequeños ajustes de UI o documentación.
- Mantén sincronizado el valor de `version.json` con cualquier lugar donde se muestre la versión (p.ej. metadatos de FastAPI o la UI). No dupliques valores sueltos; lee siempre desde el JSON.

## Testing
- Tests disponibles en `tests/`; ejecútalos con `pytest` cuando modifiques lógica.
- Si añades endpoints o UI, indica cómo verificaste (comandos o capturas) en el PR.
- Para activar pruebas reales contra firewalls, el entorno de CI puede exponer algunas variables. Las pruebas se ejecutan solo si
  las variables de OPNsense correspondientes están presentes:
  - OPNsense: `TEST_FIREWALL_OPNSENSE_BASE_URL`, `TEST_FIREWALL_OPNSENSE_API_KEY`, `TEST_FIREWALL_OPNSENSE_API_SECRET`,
    `TEST_FIREWALL_OPNSENSE_ALIAS_NAME`, `TEST_FIREWALL_OPNSENSE_VERIFY_SSL`.
  - Ajustes comunes: `TEST_FIREWALL_APPLY_CHANGES` y `TEST_FIREWALL_TIMEOUT`.

## Scripts de Utilidad
El directorio `scripts/` contiene herramientas de diagnóstico y mantenimiento:
- `diagnose_opnsense.py` - Diagnóstico completo de funciones de OPNsense

Ver `scripts/README.md` para documentación detallada.

## Estructura de Documentación
- `README.md` - Documentación principal del proyecto
- `AGENTS.md` - Este archivo (guía para contribuidores)
- `CHANGELOG.md` - Historial de cambios
- `SECURITY_REVIEW.md` - Auditoría de seguridad y mejores prácticas
- `reference_docs/` - Documentación de APIs externas (OPNsense)
- `scripts/README.md` - Documentación de scripts de utilidad

## El proyecto

- Qué es: núcleo de defensa para homelabs: recibe ofensas de sus plugins
  (proxytrap, portdetector, MimosaNPM), aplica reglas y bloquea IPs
  temporalmente en OPNsense/pfSense vía alias. Backend FastAPI
  (`mimosa/`), UI SPA en SvelteKit (`mimosa-ui/`, servida desde
  `mimosa/web/static/ui/`), BD SQLite en `data/` (Postgres opcional).
- Cómo se arranca: en desarrollo, `uvicorn mimosa.web.app:app --reload`
  (puerto 8000). **Este checkout es el despliegue de producción**: corre como
  contenedor con `docker compose up -d`, la web real en el 6000 y con puertos
  trampa que bloquean a quien se conecta — lee `docs/knowledge/despliegue.md`
  antes de tocar o diagnosticar nada en caliente.
- Cómo se prueba: `pytest` (tests en `tests/`). Los tests contra firewall real
  solo corren si están las variables `TEST_FIREWALL_*` (ver «Testing»).
- Qué no se toca sin preguntar: `data/` (BD y config de producción),
  `docker-compose.yml` y el contenedor en marcha, el firewall pfSense real
  (10.0.0.1) y sus aliases, y los secretos (`.env`).

## Cómo trabajar

- No digas que algo está hecho o funciona sin la prueba delante: la salida
  del test, del build o del despliegue. Si no lo has podido comprobar, dilo.
- Ante un fallo, primero reprodúcelo y encuentra la causa; después arréglalo.
- Si el proyecto tiene tests, un fallo se arregla con un test que falla antes
  del arreglo y pasa después.
- Una revisión, de una persona o de otro agente, se comprueba punto por punto
  antes de aplicarla o rechazarla.

## Higiene del repositorio

- `.gitignore` al día desde el principio: al añadir un lenguaje, un gestor de
  paquetes o una herramienta, ignora lo que genera (dependencias, entornos
  virtuales, builds, cachés, logs) ANTES del primer commit que lo arrastraría.
- Si creas un `Dockerfile`, crea a la vez su `.dockerignore`: como mínimo
  `.git`, dependencias, builds y `.env*`.
- Nunca hagas commit de secretos ni de ficheros `.env`. Deja un `.env.example`
  con los nombres de las variables y sin valores.

## Dónde estás

Quien te habla probablemente te sigue desde la web o el móvil de Fulcrum, no
desde esta terminal: dale enlaces absolutos y clicables, nunca `localhost`.

**Contenedor de Fulcrum** (existe `FULCRUM_CONTAINER`) o **workspace de
Coder** (existe `CODER=true`), los dos con `VSCODE_PROXY_URI`:

- Cada puerto en el que escuches tiene su URL: `VSCODE_PROXY_URI` con
  `{{port}}` sustituido por el puerto:
  `echo "$VSCODE_PROXY_URI" | sed 's/{{port}}/5173/'`
- Ese enlace exige la sesión del usuario en Fulcrum (o en Coder): lo abre su
  navegador, no un `curl` desde fuera.
- Si el contenedor tiene escritorio, lo que abras con interfaz gráfica el
  usuario lo ve allí.
- La app se sirve en la raíz de un subdominio. Si el framework comprueba el
  `Host` (Vite `server.allowedHosts`, Django `ALLOWED_HOSTS`...), añade ese
  dominio.
- En Coder, lo que no esté bajo `$HOME` puede perderse al reiniciar el
  workspace (paquetes instalados con `apt`, `/tmp`).

**Otra máquina** (sin `VSCODE_PROXY_URI`): no hay proxy de puertos. Para
enseñar algo en un puerto, pregunta cómo exponerlo; no abras puertos al
exterior por tu cuenta.

**En las dos**: lanza los servidores de larga duración en segundo plano
(`tmux`, `nohup ... &`) y di cómo pararlos. Uno en primer plano bloquea tu
turno.

## Tareas

Las tareas del proyecto y su estado viven en `docs/tareas/`, un fichero por
línea de trabajo (lo cuenta `docs/tareas/README.md`). Dentro de Fulcrum se
llevan con sus herramientas de tareas; fuera, con `python3 .fulcrum/bin/tareas`.
Apunta ahí lo que te piden y lo que propones, y márcalo hecho cuando lo hayas
comprobado. Si trabajas para un agente que te supervisa, marcarlo hecho sólo
propone el cierre: él lo verifica y lo cierra. Lo que el usuario conteste en
una tarea está en su fichero de detalle, en «Del usuario».

## Conocimiento

Lo que se aprende trabajando en el proyecto vive en `docs/knowledge/`, una
entrada corta por cosa y un fichero por tema; `docs/knowledge/README.md` es su
índice. Léelo al empezar una tarea y busca ahí antes de rebuscar en el código.
Cuando aprendas algo que costó encontrar (por qué algo es así, cómo se hace,
qué falla), apúntalo en el momento; si una entrada ya no es cierta, corrígela
o márcala obsoleta. Dentro de Fulcrum, con sus herramientas de conocimiento;
fuera, con `python3 .fulcrum/bin/knowledge`. Las decisiones con alternativas
van a un ADR en `docs/DECISIONS/`; luego `python3 .fulcrum/bin/knowledge mapa`
pone al día su índice y `docs/README.md`, el mapa de qué va dónde.

## Trabajo concurrente

Puede haber otros agentes trabajando a la vez en este mismo repositorio.
Coordínate con ellos con las herramientas de Fulcrum (servidor MCP `fulcrum`).

- Haz commit sólo de tus ficheros (`git add <ruta>`), nunca `git add -A` ni
  `git commit -a`.
- Si ves cambios que no son tuyos, no los reviertas ni los incluyas.

## Reglas del coder

Las sigue cada sesión que un agente (el del proyecto) lanza para un encargo:
Fulcrum se las pasa con él, así que el encargo sólo trae lo propio de la
tarea. No van con quien trabaja directamente con el usuario. Ajústalas a este
proyecto.

- Trabaja en un worktree propio creado desde la rama principal, siempre en
  `.worktrees/<nombre>` dentro del proyecto
  (`git worktree add .worktrees/<nombre> -b <nombre> main`), no en la
  carpeta del proyecto ni fuera de ella: ahí Fulcrum lo ve y avisa de lo que
  queda sin integrar. Si el encargo lleva tarea, llámalo como ella
  (`agentes-180`). Si el encargo ya te deja en uno, sigue en él.
- Haz commit sólo de tus ficheros, por nombre (`git add <ruta>`).
- Sin push, merge, subida de versión ni despliegue: lo integra quien te lo
  encargó.
- La máquina es compartida: tests y builds de uno en uno y con límite de
  memoria.
- Un fallo se arregla con un test que falla antes y pasa después. Al final,
  los tests del proyecto enteros.
- Al terminar, devuelve tus commits, la salida de los tests, las decisiones
  que tomaste y lo que no pudiste comprobar.
