# Telecom Transandina – Auditoría y respaldo de configuración (Netmiko)

Script en Python que se conecta por SSH a los nodos de la red, respalda la `running-config`,
revisa reglas básicas de hardening y deja todo registrado con `logging` (archivo + Syslog).

## Cómo usarlo

```bash
pip install -r requirements.txt
export NET_USER=usuario_auditor
export NET_PASS='clave'
export SYSLOG_SERVER=10.0.0.50   # opcional
python auditoria_respaldo.py
```

En Google Colab: `!pip install netmiko`, cargar las claves con `getpass` en `os.environ`
y ejecutar el script.

## Buenas prácticas aplicadas

- **Sin credenciales en el código:** se leen de variables de entorno (`.env` está en `.gitignore`).
- **Comentarios y docstrings** en todas las funciones.
- **try/except** para `NetmikoTimeoutException` y `NetmikoAuthenticationException`: si un nodo
  falla, el script sigue con el siguiente.
- **logging** con hora UTC (ISO 8601) y envío opcional a Syslog (RFC 5424, UDP 514).
- **Respaldos con fecha y hash SHA-256** para comprobar su integridad.

## Leer un traceback

Los errores inesperados se guardan con `log.exception`, que incluye el traceback completo
(archivo, línea y función). Se lee de abajo hacia arriba: la última línea dice el tipo de error
y las de arriba muestran dónde ocurrió.
