"""
auditoria_respaldo.py
Telecom Transandina - Auditoría y respaldo de configuración vía SSH (Netmiko)

Qué hace:
    1. Se conecta por SSH a cada nodo del inventario.
    2. Descarga la running-config y la guarda como respaldo con fecha y hora.
    3. Revisa reglas básicas de seguridad (hardening) y avisa si falta alguna.
    4. Registra todo con el módulo logging (archivo local + Syslog opcional).
    5. Si un nodo no responde (timeout) el error se captura y el script
       sigue con el siguiente nodo, sin detenerse.

Credenciales: se leen desde variables de entorno (NET_USER, NET_PASS, NET_SECRET).
Nunca se escriben dentro del código.

Autor: Brandon Sazo
"""

import os
import time
import socket
import hashlib
import logging
import logging.handlers
from datetime import datetime, timezone
from pathlib import Path

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

# ---------------- Variables globales ----------------
CARPETA_RESPALDOS = Path("respaldos")          # aquí quedan los .cfg
ARCHIVO_LOG = "auditoria_red.log"              # registro de auditoría local
SYSLOG_SERVER = os.getenv("SYSLOG_SERVER")     # ej: "10.0.0.50" (opcional)
TIMEOUT_SSH = 5                                # segundos antes de dar el nodo por caído

# Credenciales desde variables de entorno (evita el hardcoding)
USUARIO = os.getenv("NET_USER")
CLAVE = os.getenv("NET_PASS")
SECRET = os.getenv("NET_SECRET", "")

# Reglas mínimas de hardening que debe tener cada equipo
REGLAS_SEGURIDAD = {
    "service password-encryption": "Cifrado de claves activo",
    "transport input ssh": "Acceso remoto solo por SSH",
    "exec-timeout": "Cierre de sesiones inactivas",
    "ntp server": "Reloj sincronizado con NTP",
    "logging host": "Envío de logs a servidor Syslog",
}

# Inventario de nodos regionales
# "lab_simulado" = nodo de laboratorio que responde con una config de ejemplo
# (sirve para probar el flujo completo sin tener un router real a mano).
INVENTARIO = [
    {"nombre": "NODO-LAB-SANTIAGO", "host": "lab.local", "device_type": "lab_simulado"},
    {"nombre": "NODO-ANTOFAGASTA", "host": "10.255.255.1", "device_type": "cisco_ios"},
]


def configurar_logging():
    """Prepara el registro de auditoría con fecha/hora en UTC (ISO 8601).

    Escribe en un archivo local, muestra en pantalla y, si existe la variable
    SYSLOG_SERVER, también envía cada evento al servidor Syslog central (UDP 514).
    """
    formato = logging.Formatter(
        "%(asctime)sZ | %(levelname)-8s | %(nombre_nodo)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    formato.converter = time.gmtime  # hora UTC para que todos los nodos coincidan

    logger = logging.getLogger("auditoria")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    for handler in (logging.FileHandler(ARCHIVO_LOG, encoding="utf-8"), logging.StreamHandler()):
        handler.setFormatter(formato)
        logger.addHandler(handler)

    if SYSLOG_SERVER:
        syslog = logging.handlers.SysLogHandler(address=(SYSLOG_SERVER, 514))
        syslog.setFormatter(logging.Formatter("auditoria-red: %(levelname)s %(nombre_nodo)s %(message)s"))
        logger.addHandler(syslog)

    return logger


class ConexionSimulada:
    """Imita una sesión de Netmiko para el nodo de laboratorio."""

    CONFIG_EJEMPLO = """hostname NODO-LAB-SANTIAGO
service password-encryption
ntp server 10.0.0.10
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.0
line vty 0 4
 transport input ssh telnet
!
end"""

    def __init__(self, host):
        self.host = host

    def enable(self):
        pass

    def send_command(self, comando):
        return self.CONFIG_EJEMPLO if comando == "show running-config" else ""

    def disconnect(self):
        pass


def conectar(equipo):
    """Abre la sesión SSH con el equipo (o la simulada si es el nodo de laboratorio)."""
    if equipo["device_type"] == "lab_simulado":
        return ConexionSimulada(equipo["host"])
    return ConnectHandler(
        device_type=equipo["device_type"],
        host=equipo["host"],
        username=USUARIO,
        password=CLAVE,
        secret=SECRET,
        conn_timeout=TIMEOUT_SSH,
    )


def auditar_config(config, log):
    """Revisa la running-config contra REGLAS_SEGURIDAD y devuelve cuántas fallan."""
    fallas = 0
    for regla, descripcion in REGLAS_SEGURIDAD.items():
        if regla in config:
            log.info(f"OK - {descripcion}")
        else:
            log.warning(f"FALTA - {descripcion} ('{regla}')")
            fallas += 1
    if "telnet" in config:
        log.warning("RIESGO - Telnet habilitado en las líneas VTY (texto plano)")
        fallas += 1
    return fallas


def respaldar_equipo(equipo, logger):
    """Conecta, respalda la running-config y la audita. Devuelve True si terminó bien."""
    log = logging.LoggerAdapter(logger, {"nombre_nodo": equipo["nombre"]})
    conexion = None
    try:
        log.info(f"Conectando por SSH a {equipo['host']}...")
        conexion = conectar(equipo)
        conexion.enable()

        config = conexion.send_command("show running-config")

        # Guardar respaldo con fecha y hora en el nombre
        CARPETA_RESPALDOS.mkdir(exist_ok=True)
        sello = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        archivo = CARPETA_RESPALDOS / f"{equipo['nombre']}_{sello}.cfg"
        archivo.write_text(config, encoding="utf-8")

        # Huella SHA-256 para poder comprobar después que el respaldo no fue alterado
        huella = hashlib.sha256(config.encode()).hexdigest()
        log.info(f"Respaldo guardado en {archivo} (SHA-256: {huella[:16]}...)")

        fallas = auditar_config(config, log)
        log.info(f"Auditoría terminada: {fallas} hallazgo(s) de seguridad")
        return True

    except NetmikoTimeoutException:
        log.error(f"TIMEOUT - {equipo['host']} no respondió en {TIMEOUT_SSH} s. Se continúa con el siguiente nodo.")
    except NetmikoAuthenticationException:
        log.error("AUTENTICACIÓN - usuario o clave inválidos. Revisar variables de entorno.")
    except (socket.gaierror, OSError) as error:
        log.error(f"RED - no se pudo llegar al equipo: {error}")
    except Exception as error:  # cualquier otro problema queda registrado con su traceback
        log.exception(f"ERROR INESPERADO - {error}")
    finally:
        if conexion:
            conexion.disconnect()
            log.info("Sesión SSH cerrada")
    return False


def main():
    """Recorre el inventario completo y muestra un resumen al final."""
    logger = configurar_logging()
    general = logging.LoggerAdapter(logger, {"nombre_nodo": "GENERAL"})

    if not USUARIO or not CLAVE:
        general.error("Faltan las variables de entorno NET_USER / NET_PASS. Se detiene la ejecución.")
        return

    general.info(f"Inicio de auditoría - {len(INVENTARIO)} nodos")
    exitosos = sum(respaldar_equipo(equipo, logger) for equipo in INVENTARIO)
    general.info(f"Fin de auditoría - exitosos: {exitosos} | con falla: {len(INVENTARIO) - exitosos}")


if __name__ == "__main__":
    main()
