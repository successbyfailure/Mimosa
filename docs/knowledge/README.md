# Conocimiento del proyecto

Lo que se ha aprendido trabajando en este proyecto: por qué algo es así, cómo
se hace algo, qué falla, dónde está algo. Una entrada por cosa, en
`docs/knowledge/<tema>.md`; este índice lo genera el script y sólo lista las
vigentes. Léelo al empezar una tarea; abre una entrada sólo si te hace falta.

- Dentro de Fulcrum: `knowledge_search`, `knowledge_show`, `knowledge_add`,
  `knowledge_update`. Fuera: `python3 .fulcrum/bin/knowledge --help`.
- Tipos: `aprendizaje` (por qué es así), `receta` (cómo se hace), `problema`
  (algo que falla y no es una tarea), `decision` (enlaza su ADR) y
  `referencia` (dónde está algo).
- Escribe en el momento en que aprendes algo que costó encontrar, y corrige o
  marca obsoleta una entrada en cuanto veas que ya no es cierta. No edites
  este índice a mano.

## Datos (`datos`)

- datos#1 [problema] La base de datos crece sin límite: sin retención automática hay que purgarla a mano cada pocos meses
- datos#2 [aprendizaje] SQLite ignora la PK en «WHERE id > ? GROUP BY plugin»: recorre el índice de plugin entero; el delta se agrega en Python

## Despliegue (`despliegue`)

- despliegue#1 [referencia] Este checkout es producción: la web real escucha en el 6000 y los puertos 8000/8080/3000/5000/8001 son trampas

## Firewalls (`firewalls`)

- firewalls#1 [aprendizaje] La API REST v2 de pfSense lee los parámetros de control (apply) del body, no de la query string
- firewalls#2 [aprendizaje] La protección de una IP tiene tres estados: un error al comprobarla no la bloquea ni la desbloquea

## Interfaz web (`ui`)

- ui#1 [decision] La interfaz es una SPA SvelteKit servida por FastAPI; las plantillas antiguas se retiraron
- ui#2 [aprendizaje] El build de la SPA (mimosa/web/static/ui/) está gitignorado: en un worktree limpio no existe y spa_entry devuelve 404

## observabilidad (`observabilidad`)

- observabilidad#1 [aprendizaje] El bucle de mantenimiento pisa timestamps que un test acaba de envejecer
- observabilidad#2 [aprendizaje] uvicorn configura el logging en Config.__init__, antes de importar la app

## operacion (`operacion`)

- operacion#1 [aprendizaje] Los parámetros de control de la API v2 de pfSense (apply, append…) van en el body según el content-type
- operacion#2 [aprendizaje] VACUUM de la BD grande: temporal a disco y mejor VACUUM INTO
- operacion#3 [aprendizaje] La suite no puede correrse en el checkout de producción
- operacion#4 [problema] forget_inactive_ips borra bloqueos de IPs sin ofensa registrada (last_offense_at NULL): tests flaky y posible pérdida de bloqueos manuales
- operacion#5 [receta] Logs JSON: MIMOSA_LOG_JSON=1 y por qué se configura al importar la app

## Seguridad (`seguridad`)

- seguridad#1 [aprendizaje] Las cabeceras de proxy solo se aceptan del proxy de confianza (MIMOSA_TRUSTED_PROXIES); desde cualquier otro peer manda la IP del socket
- seguridad#2 [decision] Las trampas UDP no generan ofensa ni bloqueo por defecto: el origen de un datagrama es falsificable
- seguridad#3 [aprendizaje] Las cabeceras de proxy solo valen si se valida el peer del socket
