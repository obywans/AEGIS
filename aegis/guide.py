"""AEGIS GUIDE: builds a personalised 10-section defensive guide for one finding.

Values from the finding (IP, path, user...) come from the observed system, so they are validated and
shell-quoted before they go into any command.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from importlib import resources
from typing import Any

ATTACK = json.loads(resources.files("aegis.knowledge").joinpath("attack.json").read_text())
SEV_TEXT = {"en": {"info": "information", "low": "low", "medium": "medium", "high": "high", "critical": "critical"},
            "es": {"info": "información", "low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}}


def T(en: str, es: str) -> dict:
    return {"en": en, "es": es}


# Each rule: simple explanation, consequences, steps (text, command, risk, impact, shield action), recovery, verify.
KB: dict[str, dict] = {
    "R-AUTH-001": {
        "simple": T("Someone tried many passwords to enter this computer through SSH (remote access). "
                    "This is common on the internet. It becomes dangerous if a password is weak.",
                    "Alguien probó muchas contraseñas para entrar en este ordenador por SSH (acceso remoto). "
                    "Esto es frecuente en internet. Es peligroso si una contraseña es débil."),
        "consequences": T("If one password is guessed, the attacker gets a shell with that user's rights.",
                          "Si acierta una contraseña, el atacante obtiene una consola con los permisos de ese usuario."),
        "steps": [
            (T("Block the source address in the firewall.", "Bloquee la dirección de origen en el cortafuegos."),
             "sudo aegis shield block-ip {ip} --finding {fid} --confirm",
             T("If the address is shared (office NAT, VPN), legitimate users behind it lose access.",
               "Si la dirección es compartida (NAT de oficina, VPN), los usuarios legítimos detrás de ella pierden el acceso."),
             "low", "block-ip"),
            (T("Use SSH keys and disable password login.", "Use claves SSH y desactive el acceso con contraseña."),
             "sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sudo sshd -t",
             T("Do this only after your own key works, or you lock yourself out.",
               "Hágalo solo cuando su propia clave funcione, o se quedará fuera."), "high", None),
            (T("Install an automatic ban tool such as fail2ban.", "Instale una herramienta de bloqueo automático como fail2ban."),
             "{install} fail2ban", T("Low risk. Check its whitelist for your own addresses.",
                                       "Riesgo bajo. Revise su lista blanca para sus propias direcciones."), "low", None),
        ],
        "recovery": T("Remove the block with: sudo aegis shield rollback <action-id>",
                      "Quite el bloqueo con: sudo aegis shield rollback <id-de-acción>"),
        "verify": "sudo nft list table inet aegis",
    },
    "R-AUTH-002": {
        "simple": T("An address that failed many logins then logged in successfully. The password may be guessed.",
                    "Una dirección que falló muchos accesos después entró con éxito. La contraseña puede estar adivinada."),
        "consequences": T("An attacker may control the account {user}. Treat it as a possible incident.",
                          "Un atacante puede controlar la cuenta {user}. Trátelo como un posible incidente."),
        "steps": [
            (T("Check who is logged in now.", "Compruebe quién está conectado ahora."), "who; last -n 20 {user}",
             T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
            (T("Block the source address.", "Bloquee la dirección de origen."),
             "sudo aegis shield block-ip {ip} --finding {fid} --confirm",
             T("Blocks only new connections from this address.", "Bloquea solo conexiones nuevas desde esa dirección."),
             "low", "block-ip"),
            (T("Change the password of the account and remove unknown SSH keys.",
               "Cambie la contraseña de la cuenta y elimine las claves SSH desconocidas."),
             "sudo passwd {user}; sudo cat \"$(getent passwd {user} | cut -d: -f6)/.ssh/authorized_keys\"",
             T("Tell the real owner of the account before you change it.",
               "Avise al dueño real de la cuenta antes de cambiarla."), "high", None),
        ],
        "recovery": T("If the account was compromised, restore changed files from a backup made before the login time.",
                      "Si la cuenta fue comprometida, restaure los archivos cambiados desde una copia anterior al acceso."),
        "verify": "last -n 20 {user}",
    },
    "R-PROC-001": {
        "simple": T("A program runs from a temporary folder. Normal software rarely does this; malware often does.",
                    "Un programa se ejecuta desde una carpeta temporal. El software normal casi nunca lo hace; el malware sí."),
        "consequences": T("If it is malware it can mine crypto, steal data or open a back door.",
                          "Si es malware puede minar criptomonedas, robar datos o abrir una puerta trasera."),
        "steps": [
            (T("Freeze the process (reversible) so it stops working but stays for analysis.",
               "Congele el proceso (reversible) para que deje de trabajar pero quede para el análisis."),
             "sudo aegis shield suspend {pid} --finding {fid} --confirm",
             T("If it is a legitimate tool, that tool stops until you resume it.",
               "Si es una herramienta legítima, se detiene hasta que la reanude."), "low", "suspend"),
            (T("Scan the file with ClamAV.", "Analice el archivo con ClamAV."), "clamscan --no-summary {exe}",
             T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
            (T("Move the file to quarantine.", "Mueva el archivo a cuarentena."),
             "sudo aegis shield quarantine {exe} --finding {fid} --confirm",
             T("The program cannot start again until you restore it.", "El programa no puede volver a arrancar hasta que lo restaure."),
             "high", "quarantine"),
        ],
        "recovery": T("Resume with 'aegis shield rollback <action-id>'. Restore a quarantined file the same way.",
                      "Reanude con 'aegis shield rollback <id-de-acción>'. Restaure un archivo en cuarentena igual."),
        "verify": "ps -o pid,stat,cmd -p {pid}",
    },
    "R-PROC-002": {
        "simple": T("A running program's file was deleted from disk. After updates this is normal; otherwise malware hides like this.",
                    "Se borró del disco el archivo de un programa que sigue en marcha. Tras actualizar es normal; si no, el malware se oculta así."),
        "consequences": T("Hidden programs are harder to find and to analyse.", "Los programas ocultos son más difíciles de encontrar y analizar."),
        "steps": [
            (T("If you updated packages recently, restart the service or the computer.",
               "Si actualizó paquetes hace poco, reinicie el servicio o el ordenador."), "sudo needrestart -r l || true",
             T("No risk: lists services only.", "Sin riesgo: solo lista servicios."), "low", None),
            (T("Otherwise copy the binary from memory for analysis.", "Si no, copie el binario desde la memoria para analizarlo."),
             "sudo cp /proc/{pid}/exe /root/aegis-sample-{pid}", T("Keep the copy away from production use.",
                                                                     "Guarde la copia lejos del uso en producción."),
             "low", None),
            (T("Freeze the process.", "Congele el proceso."), "sudo aegis shield suspend {pid} --finding {fid} --confirm",
             T("The service stops until you resume it.", "El servicio se detiene hasta que lo reanude."), "low", "suspend"),
        ],
        "recovery": T("Resume with 'aegis shield rollback <action-id>'.", "Reanude con 'aegis shield rollback <id-de-acción>'."),
        "verify": "ls -l /proc/{pid}/exe",
    },
    "R-NET-001": {
        "simple": T("A program started to accept network connections on a port that was not open before.",
                    "Un programa empezó a aceptar conexiones de red en un puerto que antes no estaba abierto."),
        "consequences": T("If not expected, it can be a back door or an exposed test service.",
                          "Si no es esperado, puede ser una puerta trasera o un servicio de pruebas expuesto."),
        "steps": [
            (T("Identify the program behind the port.", "Identifique el programa detrás del puerto."),
             "sudo ss -lntup | grep ':{port} '", T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
            (T("If you know it and want it, accept it into the baseline.", "Si lo conoce y lo quiere, acéptelo en la línea base."),
             "sudo aegis baseline --accept", T("Accepts every current change: check other findings first.",
                                               "Acepta todos los cambios actuales: revise antes los otros hallazgos."),
             "low", None),
            (T("If not, freeze the program.", "Si no, congele el programa."),
             "sudo aegis shield suspend {pid} --finding {fid} --confirm",
             T("The service stops until you resume it.", "El servicio se detiene hasta que lo reanude."), "low", "suspend"),
        ],
        "recovery": T("Resume with 'aegis shield rollback <action-id>'.", "Reanude con 'aegis shield rollback <id-de-acción>'."),
        "verify": "sudo ss -lntup | grep ':{port} ' || echo closed",
    },
    "R-NET-002": {
        "simple": T("This computer talks to an address that is on your list of known bad indicators.",
                    "Este ordenador habla con una dirección que está en su lista de indicadores maliciosos."),
        "consequences": T("It can be malware sending data out or receiving commands.",
                          "Puede ser malware que envía datos o recibe órdenes."),
        "steps": [
            (T("Block the address.", "Bloquee la dirección."), "sudo aegis shield block-ip {ip} --finding {fid} --confirm",
             T("If the indicator list is wrong, a legitimate service breaks.",
               "Si la lista de indicadores está mal, se rompe un servicio legítimo."), "low", "block-ip"),
        ],
        "recovery": T("Remove the block with 'aegis shield rollback <action-id>'.",
                      "Quite el bloqueo con 'aegis shield rollback <id-de-acción>'."),
        "verify": "sudo nft list table inet aegis",
    },
    "R-FIM-001": {
        "simple": T("An important system file changed since the reference state (baseline).",
                    "Un archivo importante del sistema cambió desde el estado de referencia (línea base)."),
        "consequences": T("Attackers change these files to keep access (new users, keys, scheduled tasks).",
                          "Los atacantes cambian estos archivos para mantener el acceso (usuarios, claves, tareas)."),
        "steps": [
            (T("Look at the file and its recent changes.", "Mire el archivo y sus cambios recientes."),
             "sudo ls -l {path} && sudo tail -n 30 {path}", T("No risk: read only.", "Sin riesgo: solo lectura."),
             "low", None),
            (T("If you made the change, accept it into the baseline.", "Si usted hizo el cambio, acéptelo en la línea base."),
             "sudo aegis baseline --accept", T("Accepts every current change.", "Acepta todos los cambios actuales."),
             "low", None),
            (T("If you did not, restore the file from a backup and look for how it changed.",
               "Si no, restaure el archivo desde una copia y busque cómo cambió."), "",
             T("Restoring the wrong version can break logins.", "Restaurar una versión equivocada puede romper los accesos."),
             "high", None),
        ],
        "recovery": T("Keep a copy of the changed file before you restore it, as evidence.",
                      "Guarde una copia del archivo cambiado antes de restaurarlo, como prueba."),
        "verify": "sha256sum {path}",
    },
    "R-ACC-001": {
        "simple": T("There is a second administrator account (UID 0). Attackers add these to keep control.",
                    "Hay una segunda cuenta de administrador (UID 0). Los atacantes las añaden para mantener el control."),
        "consequences": T("Full control of the computer by whoever has the password of {user}.",
                          "Control total del ordenador para quien tenga la contraseña de {user}."),
        "steps": [
            (T("Lock the account.", "Bloquee la cuenta."), "sudo usermod -L -e 1 {user}",
             T("If the account is legitimate, its owner loses access.", "Si la cuenta es legítima, su dueño pierde el acceso."),
             "high", None),
        ],
        "recovery": T("Unlock with: sudo usermod -U -e '' {user}", "Desbloquee con: sudo usermod -U -e '' {user}"),
        "verify": "sudo passwd -S {user}",
    },
    "R-ACC-002": {
        "simple": T("An account has no password. Anyone can use it.", "Una cuenta no tiene contraseña. Cualquiera puede usarla."),
        "consequences": T("Local or remote login without any secret.", "Acceso local o remoto sin ningún secreto."),
        "steps": [
            (T("Lock the account or set a strong password.", "Bloquee la cuenta o ponga una contraseña fuerte."),
             "sudo passwd -l {user}", T("The owner loses access until you set a password.",
                                         "El dueño pierde el acceso hasta que ponga una contraseña."), "high", None),
        ],
        "recovery": T("Unlock with: sudo passwd -u {user}", "Desbloquee con: sudo passwd -u {user}"),
        "verify": "sudo passwd -S {user}",
    },
    "R-CFG-001": {
        "simple": T("SSH lets the administrator (root) log in directly with a password.",
                    "SSH permite que el administrador (root) entre directamente con contraseña."),
        "consequences": T("Attackers only need to guess one password to get full control.",
                          "Al atacante le basta con adivinar una contraseña para tener control total."),
        "steps": [
            (T("Set PermitRootLogin to 'no' (A.E.G.I.S. keeps a backup and tests the file).",
               "Ponga PermitRootLogin en 'no' (A.E.G.I.S. guarda una copia y prueba el archivo)."),
             "sudo aegis shield harden-sshd --finding {fid} --confirm",
             T("If you only enter as root, create a normal user with sudo first.",
               "Si solo entra como root, cree antes un usuario normal con sudo."), "high", "harden-sshd"),
        ],
        "recovery": T("Restore the old file with 'aegis shield rollback <action-id>'.",
                      "Restaure el archivo anterior con 'aegis shield rollback <id-de-acción>'."),
        "verify": "grep -i '^PermitRootLogin' /etc/ssh/sshd_config",
    },
    "R-CFG-002": {
        "simple": T("SSH accepts accounts with an empty password.", "SSH acepta cuentas con contraseña vacía."),
        "consequences": T("Remote login without a secret.", "Acceso remoto sin secreto."),
        "steps": [
            (T("Set PermitEmptyPasswords to 'no'.", "Ponga PermitEmptyPasswords en 'no'."),
             "sudo sed -i 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && sudo sshd -t",
             T("Low risk.", "Riesgo bajo."), "low", None),
        ],
        "recovery": T("Edit /etc/ssh/sshd_config back.", "Vuelva a editar /etc/ssh/sshd_config."),
        "verify": "grep -i '^PermitEmptyPasswords' /etc/ssh/sshd_config",
    },
    "R-CFG-003": {
        "simple": T("Every user can write a security file. Any user can make themselves administrator.",
                    "Cualquier usuario puede escribir un archivo de seguridad y hacerse administrador."),
        "consequences": T("Privilege escalation to root.", "Escalada de privilegios a root."),
        "steps": [
            (T("Remove write permission for others.", "Quite el permiso de escritura a los demás."), "sudo chmod o-w {path}",
             T("Low risk.", "Riesgo bajo."), "low", None),
        ],
        "recovery": T("Restore the previous mode with chmod if a tool breaks.",
                      "Restaure el modo anterior con chmod si una herramienta falla."),
        "verify": "stat -c '%a %n' {path}",
    },
    "R-CFG-005": {
        "simple": T("A sudo rule lets {who} become root without typing a password.",
                    "Una regla de sudo permite a {who} convertirse en root sin escribir contraseña."),
        "consequences": T("Anyone who takes over this account gets full control of the computer at once.",
                          "Quien tome el control de esta cuenta obtiene el control total del equipo de inmediato."),
        "steps": [
            (T("Open the rule in the sudo editor. Keep a second root session open while you edit.",
               "Abra la regla en el editor de sudo. Mantenga abierta una segunda sesión de root mientras edita."),
             "sudo visudo -f {file}",
             T("visudo checks the syntax before it saves. A broken rule can still lock you out of sudo.",
               "visudo comprueba la sintaxis antes de guardar. Una regla rota puede dejarle sin sudo."), "medium", None),
            (T("Replace NOPASSWD: ALL with a short list of commands, or remove NOPASSWD.",
               "Cambie NOPASSWD: ALL por una lista corta de órdenes, o quite NOPASSWD."),
             "sudo visudo -c",
             T("Scripts that call sudo without a password stop working. Test them first.",
               "Los scripts que llaman a sudo sin contraseña dejan de funcionar. Pruébelos antes."), "medium", None),
        ],
        "recovery": T("Restore the old line with visudo, from the second root session.",
                      "Restaure la línea anterior con visudo, desde la segunda sesión de root."),
        "verify": "sudo grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d",
    },
    "R-VULN-001": {
        "simple": T("Security fixes are available but not installed.", "Hay correcciones de seguridad disponibles sin instalar."),
        "consequences": T("Known holes stay open. Attackers use public exploits for them.",
                          "Los fallos conocidos siguen abiertos. Los atacantes usan exploits públicos."),
        "steps": [
            (T("Install the security updates.", "Instale las actualizaciones de seguridad."), "{upgrade}",
             T("Services can restart. Do it in a maintenance window on servers.",
               "Los servicios pueden reiniciarse. En servidores, hágalo en una ventana de mantenimiento."), "high", None),
        ],
        "recovery": T("Take a snapshot or backup before you upgrade.", "Haga una instantánea o copia antes de actualizar."),
        "verify": "sudo aegis scan",
    },
    "R-DATA-001": {
        "simple": T("A file or folder that can give away data sits inside a folder that a web server usually serves "
                    "(a secret or key file, a source repository, or a backup). If the server publishes it, anyone on the "
                    "internet can download it. AEGIS read only the name, never the content, and cannot tell if the server "
                    "really publishes it.",
                    "Un archivo o carpeta que puede revelar datos está dentro de una carpeta que un servidor web suele publicar "
                    "(un archivo de secretos o claves, un repositorio de código o una copia de seguridad). Si el servidor lo "
                    "publica, cualquiera en internet puede descargarlo. AEGIS solo leyó el nombre, nunca el contenido, y no "
                    "puede saber si el servidor lo publica de verdad."),
        "consequences": T("An attacker can download passwords, keys, source code or documents without breaking into anything.",
                          "Un atacante puede descargar contraseñas, claves, código o documentos sin romper nada."),
        "steps": [
            (T("Look at the file: owner, size and date.", "Mire el archivo: propietario, tamaño y fecha."),
             "ls -ld {path}", T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
            (T("Search the web server logs for requests to this name. A download means the data is already out.",
               "Busque en los registros del servidor web peticiones a este nombre. Una descarga significa que los datos ya salieron."),
             "sudo grep -rF \"$(basename {path})\" /var/log/nginx /var/log/apache2 /var/log/httpd 2>/dev/null | head",
             T("No risk: read only. The log folders can differ on your system.",
               "Sin riesgo: solo lectura. Las carpetas de registros pueden variar en su sistema."), "low", None),
            (T("Move the item out of the web folder into a private folder.",
               "Mueva el elemento fuera de la carpeta web a una carpeta privada."),
             "sudo mkdir -p -m 700 /var/lib/aegis/exposed && sudo mv {path} /var/lib/aegis/exposed/",
             T("The website can break if it needs this item. Keep the new place to restore it.",
               "El sitio web puede fallar si necesita este elemento. Anote el nuevo lugar para restaurarlo."), "medium", None),
            (T("If the item holds passwords or keys, change them now, even if the logs show no download.",
               "Si el elemento contiene contraseñas o claves, cámbielas ahora, aunque los registros no muestren descargas."),
             "", T("Changing a secret can stop the services that use it. Plan the change.",
                   "Cambiar un secreto puede detener los servicios que lo usan. Planifique el cambio."), "medium", None),
        ],
        "recovery": T("Move the item back with sudo mv from /var/lib/aegis/exposed/.",
                      "Devuelva el elemento con sudo mv desde /var/lib/aegis/exposed/."),
        "verify": "test ! -e {path} && echo removed",
    },
    "R-RES-001": {
        "simple": T("A disk is almost full. Logs and updates can fail.", "Un disco está casi lleno. Los registros y las actualizaciones pueden fallar."),
        "consequences": T("Security logs stop and services crash.", "Los registros de seguridad se detienen y los servicios fallan."),
        "steps": [(T("Find the largest folders.", "Busque las carpetas más grandes."),
                   "sudo du -xh {mount} --max-depth=2 | sort -h | tail -20", T("No risk: read only.", "Sin riesgo: solo lectura."),
                   "low", None)],
        "recovery": T("Delete only files you understand.", "Borre solo los archivos que entienda."),
        "verify": "df -h {mount}",
    },
    "R-CFG-004": {
        "simple": T("A built-in macOS protection is turned off: {setting}.",
                    "Una protección incluida en macOS está desactivada: {setting}."),
        "consequences": T("{why}", "{why_es}"),
        "steps": [
            (T("Turn the protection on again.", "Vuelva a activar la protección."), "{fix}",
             T("{fix_risk}", "{fix_risk_es}"), "{fix_impact}", None),
        ],
        "recovery": T("{undo}", "{undo_es}"),
        "verify": "{check}",
    },
    "R-PERS-001": {
        "simple": T("A program was added (or changed) that macOS starts automatically (LaunchAgent or LaunchDaemon). "
                    "Installers do this all the time; malware does it to come back after a restart.",
                    "Se añadió (o cambió) un programa que macOS arranca solo (LaunchAgent o LaunchDaemon). "
                    "Los instaladores lo hacen a menudo; el malware lo hace para volver tras reiniciar."),
        "consequences": T("If it is malware, it starts again at every login or restart.",
                          "Si es malware, vuelve a arrancar en cada inicio de sesión o reinicio."),
        "steps": [
            (T("Read the item: which program it starts and with which arguments.",
               "Lea el elemento: qué programa arranca y con qué argumentos."), "plutil -p {path}",
             T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
            (T("If you installed this program, accept it into the baseline.",
               "Si usted instaló ese programa, acéptelo en la línea base."), "sudo aegis baseline --accept",
             T("Accepts every current change: check other findings first.",
               "Acepta todos los cambios actuales: revise antes los otros hallazgos."), "low", None),
            (T("If not, move the item to quarantine. It does not start at the next login or restart.",
               "Si no, mueva el elemento a cuarentena. No arrancará en el próximo inicio o reinicio."),
             "sudo aegis shield quarantine {path} --finding {fid} --confirm",
             T("If the program is legitimate, it stops starting automatically until you restore it.",
               "Si el programa es legítimo, deja de arrancar solo hasta que lo restaure."), "high", "quarantine"),
        ],
        "recovery": T("Restore the item with 'aegis shield rollback <action-id>'.",
                      "Restaure el elemento con 'aegis shield rollback <id-de-acción>'."),
        "verify": "ls -l {path}",
    },
}

# macOS: the same steps with macOS commands (keyed by rule, step index; "verify" for the final check)
MACOS: dict[str, dict[Any, Any]] = {
    "R-AUTH-001": {1: "sudo sed -i '' 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config "
                      "&& sudo sshd -t",
                   2: (T("If you do not need remote access, turn off Remote Login.",
                         "Si no necesita el acceso remoto, desactive Sesión remota."), "sudo systemsetup -setremotelogin off",
                       T("You lose SSH access to this Mac until you turn it on again.",
                         "Pierde el acceso SSH a este Mac hasta que lo vuelva a activar."), "high", None),
                   "verify": "sudo pfctl -a com.apple/aegis -t aegis_block -T show"},
    "R-AUTH-002": {2: "sudo passwd {user}; sudo cat \"$(dscl . -read /Users/{user} NFSHomeDirectory | cut -d' ' -f2)"
                      "/.ssh/authorized_keys\""},
    "R-PROC-001": {"verify": "ps -o pid,stat,command -p {pid}"},
    "R-PROC-002": {0: (T("Check when the process started and which command started it.",
                         "Compruebe cuándo arrancó el proceso y qué orden lo arrancó."), "ps -o pid,lstart,command -p {pid}",
                       T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
                   1: (T("List the files the process keeps open.", "Liste los archivos que el proceso mantiene abiertos."),
                       "sudo lsof -p {pid}", T("No risk: read only.", "Sin riesgo: solo lectura."), "low", None),
                   "verify": "ps -o pid,stat,command -p {pid}"},
    "R-NET-001": {0: "sudo lsof -nP -i :{port}", "verify": "sudo lsof -nP -i :{port} || echo closed"},
    "R-NET-002": {"verify": "sudo pfctl -a com.apple/aegis -t aegis_block -T show"},
    "R-FIM-001": {"verify": "shasum -a 256 {path}"},
    "R-ACC-001": {0: "sudo pwpolicy -u {user} -disableuser", "verify": "dscl . -read /Users/{user} UniqueID UserShell"},
    "R-ACC-002": {0: "sudo pwpolicy -u {user} -disableuser", "verify": "dscl . -read /Users/{user} AuthenticationAuthority"},
    "R-CFG-002": {0: "sudo sed -i '' 's/^PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && sudo sshd -t"},
    "R-CFG-003": {"verify": "stat -f '%Lp %N' {path}"},
    "R-RES-001": {0: "sudo du -xh -d 2 {mount} | sort -h | tail -20"},
}
MACOS_RECOVERY = {r: T("Unlock with: sudo pwpolicy -u {user} -enableuser",
                       "Desbloquee con: sudo pwpolicy -u {user} -enableuser") for r in ("R-ACC-001", "R-ACC-002")}

# R-CFG-004: what each macOS protection does and how to turn it on (commands from Apple's built-in tools)
MAC_FIX: dict[str, dict[str, Any]] = {
    "firewall": {"fix": "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
                 "check": "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
                 "undo": "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off", "impact": "low",
                 "why": T("Programs on this Mac can accept connections from the network without asking.",
                          "Los programas de este Mac pueden aceptar conexiones de la red sin preguntar."),
                 "risk": T("A program that needs incoming connections asks for permission the first time.",
                           "Un programa que necesita conexiones entrantes pide permiso la primera vez.")},
    "gatekeeper": {"fix": "sudo spctl --global-enable",
                   "check": "spctl --status",
                   "undo": "System Settings > Privacy & Security", "impact": "low",
                   "why": T("macOS runs apps that are not signed or checked by Apple without a warning.",
                            "macOS abre apps sin firma ni revisión de Apple sin avisar."),
                   "risk": T("Unsigned apps need your approval in System Settings > Privacy & Security.",
                             "Las apps sin firma necesitan su aprobación en Ajustes del Sistema > Privacidad y seguridad.")},
    "filevault": {"fix": "sudo fdesetup enable",
                  "check": "fdesetup status",
                  "undo": "sudo fdesetup disable", "impact": "high",
                  "why": T("Anyone who takes the disk or the Mac can read your files.",
                           "Quien se lleve el disco o el Mac puede leer sus archivos."),
                  "risk": T("Keep the recovery key in a safe place. Without your password or the key, the data is lost.",
                            "Guarde la clave de recuperación en un lugar seguro. Sin su contraseña o la clave, los datos se pierden.")},
    "sip": {"fix": "csrutil enable   # only from macOS Recovery (Terminal), then restart",
            "check": "csrutil status",
            "undo": "csrutil disable   # only from macOS Recovery", "impact": "high",
            "why": T("Malware with administrator rights can change system files and hide inside macOS.",
                     "Un malware con permisos de administrador puede cambiar archivos del sistema y esconderse en macOS."),
            "risk": T("Software that needs SIP off (some drivers or developer tools) stops working.",
                      "El software que necesita SIP desactivado (algunos controladores o herramientas) deja de funcionar.")},
}


def _values(f: dict, family: str) -> dict:
    """Return shell-safe values. Untrusted strings are validated or quoted, never used raw."""
    e = f["entity"]
    v = {"fid": f["id"], "ip": "", "pid": "", "path": "", "exe": "", "user": "", "port": "", "mount": "", "setting": "", "file": "", "who": ""}
    if "ip" in e:
        v["ip"] = str(ipaddress.ip_address(e["ip"]))
    if "pid" in e:
        v["pid"] = str(int(e["pid"]))
    for k in ("path", "exe", "user", "mount", "file", "who"):
        if k in e:
            v[k] = shlex.quote(str(e[k]).removesuffix(" (deleted)"))
    if "listener" in e:
        m = re.fullmatch(r"(tcp|udp)/(\d{1,5})", e["listener"])
        v["port"] = m.group(2) if m else ""
        pid = f["evidence"][0]["data"].get("pid") if f["evidence"] else None
        v["pid"] = str(int(pid)) if pid else "<pid>"
    v.update(fix="", check="", undo="", undo_es="", fix_impact="low", why="", why_es="", fix_risk="", fix_risk_es="")
    if e.get("setting") in MAC_FIX:  # R-CFG-004: a fixed key, never free text
        mf = MAC_FIX[e["setting"]]
        v.update(setting=e["setting"], fix=mf["fix"], check=mf["check"], undo=mf["undo"], undo_es=mf["undo"],
                 fix_impact=mf["impact"], why=mf["why"]["en"], why_es=mf["why"]["es"], fix_risk=mf["risk"]["en"],
                 fix_risk_es=mf["risk"]["es"])
    deb = "debian" in family or "ubuntu" in family
    if family == "darwin":
        v["install"] = "brew install"
        v["upgrade"] = "softwareupdate -l && sudo softwareupdate --install --all"
    else:
        v["install"] = "sudo apt-get install -y" if deb else "sudo dnf install -y"
        v["upgrade"] = "sudo apt-get update && sudo apt-get upgrade" if deb else "sudo dnf upgrade --security"
    return v


def build(f: dict, lang: str = "en", family: str = "debian", analysis: dict | None = None) -> dict:
    lang = lang if lang in ("en", "es") else "en"
    kb = KB.get(f["rule_id"])
    if kb is None:
        raise KeyError(f"no guide for rule {f['rule_id']}")
    v = _values(f, family)

    def fill(s: str) -> str:
        return s.format(**v)

    raw_steps = list(kb["steps"])
    verify_cmd, recovery = kb["verify"], kb["recovery"]
    if family == "darwin":
        for k, val in MACOS.get(f["rule_id"], {}).items():
            if k == "verify":
                verify_cmd = val
            elif isinstance(val, tuple):
                raw_steps[k] = val
            else:
                raw_steps[k] = (raw_steps[k][0], val, *raw_steps[k][2:])
        recovery = MACOS_RECOVERY.get(f["rule_id"], recovery)
    steps = [{"n": i + 1, "text": fill(t[lang]), "command": fill(cmd), "risk": fill(risk[lang]), "impact": fill(impact),
              "shield": sh} for i, (t, cmd, risk, impact, sh) in enumerate(raw_steps)]
    return {
        "finding_id": f["id"], "lang": lang, "title": f["title"],
        "1_description": f["title"],
        "2_evidence": f["evidence"],
        "3_simple_explanation": (analysis or {}).get("explanation") or fill(kb["simple"][lang]),
        "4_severity_confidence": {"severity": SEV_TEXT[lang][f["severity"]], "confidence": f["confidence"],
                                  "classification": f["classification"],
                                  "attack": [{"id": a, **ATTACK.get(a, {})} for a in f["attack"]]},
        "5_consequences": fill(kb["consequences"][lang]),
        "6_steps": steps,
        "7_commands_os": family or "linux",
        "8_risks": [{"step": s["n"], "risk": s["risk"], "impact": s["impact"]} for s in steps],
        "9_recovery": fill(recovery[lang]),
        "10_verification": {"command": fill(verify_cmd), "aegis": f"sudo aegis verify {f['id']}"},
        "analysis_source": (analysis or {}).get("source", "rules"),
    }


HEADINGS = {
    "es": ["Descripción", "Evidencias", "Explicación sencilla", "Gravedad y confianza", "Consecuencias",
           "Pasos de protección", "Sistema", "Riesgos", "Recuperación", "Comprobación final"],
    "en": ["Description", "Evidence", "Plain explanation", "Severity and confidence", "Consequences",
           "Protection steps", "System", "Risks", "Recovery", "Final check"],
}


def to_markdown(g: dict) -> str:
    h = HEADINGS[g["lang"]]
    sc = g["4_severity_confidence"]
    out = [f"# {g['title']}", "", f"## 1. {h[0]}", g["1_description"], "", f"## 2. {h[1]}"]
    out += [f"- `{e['id']}` ({e['source']}): `{json.dumps(e['data'], ensure_ascii=False)[:300]}`" for e in g["2_evidence"]]
    out += ["", f"## 3. {h[2]}", g["3_simple_explanation"], "", f"## 4. {h[3]}",
            f"- {sc['severity']} / {round(sc['confidence'] * 100)}% / {sc['classification']}"]
    out += [f"- ATT&CK {a['id']} {a.get('name', '')}" for a in sc["attack"]]
    out += ["", f"## 5. {h[4]}", g["5_consequences"], "", f"## 6. {h[5]}"]
    for s in g["6_steps"]:
        out.append(f"{s['n']}. {s['text']}")
        if s["command"]:
            out.append(f"   ```sh\n   {s['command']}\n   ```")
    out += ["", f"## 7. {h[6]}", g["7_commands_os"], "", f"## 8. {h[7]}"]
    out += [f"- {r['step']}: [{r['impact']}] {r['risk']}" for r in g["8_risks"]]
    out += ["", f"## 9. {h[8]}", g["9_recovery"], "", f"## 10. {h[9]}",
            f"```sh\n{g['10_verification']['command']}\n{g['10_verification']['aegis']}\n```", ""]
    return "\n".join(out)
