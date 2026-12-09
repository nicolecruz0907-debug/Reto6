# Proyecto Final - Reto 6: "Treinta y Cinco Servidores, Treinta y Cinco Versiones"
**Baselines y Cumplimiento como Código**

* **Asignatura:** Seguridad en Sistemas Operativos (Técnico Superior en Ciberseguridad)
* **Grupo:** 32
* **Caso de Estudio:** Farmacias del Istmo (35 Sucursales - Cumplimiento PCI DSS)
* **Fecha de preparación:** 8 de diciembre de 2026 | Panamá
* **Docente / CIO del caso:** Mgtr. Rodrigo Him

### Estudiantes Integrantes (Por Completar)
1. Nombre del estudiante 1:
2. Nombre del estudiante 2:
3. Nombre del estudiante 3:

---

## 1. Resumen Ejecutivo

### Contexto del Caso
Farmacias del Istmo cuenta con 35 sucursales donde los servidores se instalaron sin un estándar único, generando **212 desviaciones** detectadas en la auditoría externa de PCI DSS y un plazo de **90 días** para remediarlas. El Reto 6 exige estandarizar mediante baselines, automatizar auditorías, programar verificaciones periódicas y publicar reportes de cumplimiento.

### Avance del Grupo 32
Se creó el repositorio local `farmacias-istmo-compliance` con carpetas para `docs`, `windows`, `linux`, `dashboard` (Nginx en Docker Compose en puerto 8080 sin privilegios) y `evidencias`, además de instantáneas previas y auditorías con scripts propios y Lynis:
* **SRV-LNX02:** El script `os-audit.sh` pasó de `10/20` (50%) a `20/20` (100%) (+50 pp, superando la meta de $\ge 30$ pp) y Lynis de `56` a `67` (+11 pts).
* **SRV-LNX01:** El script `os-audit.sh` pasó de `10/20` (50%) a `19/20` (95%) (+45 pp) y Lynis de `58` a `67` (+9 pts), con ejecución diaria programada a las `02:00`.

### Hallazgo Técnico Relevante
En **SRV-LNX02** se comprobó que archivos en `/etc/ssh/sshd_config.d/` (`99-lab.conf` y `50-cloud-init.conf`) anulaban los ajustes de `/etc/ssh/sshd_config`, lo que se resolvió corrigiendo dichos archivos y creando `00-hardening.conf`, verificando siempre con `sshd -T`. Quedan como pendientes para el cierre completo la validación cruzada con ATK01 (Kali), las evidencias finales de Windows y la firma del registro de excepciones.

### Tabla Resumen de Resultados Globales

| Indicador / Componente | Estado Inicial | Estado Final | Observación |
| :--- | :--- | :--- | :--- |
| **SRV-LNX02 (`os-audit.sh`)** | 10/20 PASS (50%) | 20/20 PASS (100%) | +50 pp (meta $\ge 30$ pp cumplida) |
| **SRV-LNX02 (Lynis 3.0.9)** | 56/100 (255 pruebas) | 67/100 (259 pruebas) | +11 pts; cron diario 02:00 |
| **SRV-LNX01 (`os-audit.sh`)** | 10/20 PASS (50%) | 19/20 PASS (95%) | +45 pp; Nginx en puerto 8080 |
| **SRV-LNX01 (Lynis)** | 58/100 | 67/100 | +9 pts; cron diario 02:00 |
| **Scanner Lynis 3.1.6** | Diagnóstico inicial | `hardening_index=57` | SSH, `/etc/shadow`, `auditd` y UFW |

---

## 2. Tabla Comparativa: CIS Benchmark vs. DISA STIG vs. Microsoft Baseline (10 Controles)

| Control | CIS Benchmark | DISA STIG | Microsoft Baseline | Justificación de Elección |
| :--- | :--- | :--- | :--- | :--- |
| **1. SSH `PermitRootLogin = no`** | Deshabilitar login directo root | Prohibir root SSH | Aplica a Linux/SSH | Evita acceso directo privilegiado sin trazabilidad |
| **2. SSH `PasswordAuthentication = no`** | Usar claves SSH (ED25519) | Autenticación por clave | Aplica a Linux/SSH | Elimina fuerza bruta por contraseña |
| **3. Firewall activo (UFW / Defender)** | Activar firewall por defecto denegar | Reglas estrictas por perfil | Perfiles de red activos | Reduce superficie de red en sucursales |
| **4. Auditoría de eventos (`auditd` / Seg.)** | Registrar eventos críticos y cambios | Auditoría avanzada obligatoria | Directiva de auditoría | Garantiza trazabilidad y detección de anomalías |
| **5. Bloqueo contra fuerza bruta/intentos** | Limitar reintentos y bloquear IPs | Umbral de bloqueo estricto | Umbral de bloqueo de cuenta | Mitiga intentos repetidos de acceso |
| **6. Vigencia de contraseñas ($\le 90$ días)** | Máximo 90 días (`PASS_MAX_DAYS`) | Política de rotación periódica | Antigüedad máxima contraseña | Reduce exposición de credenciales |
| **7. Eliminación de protocolos inseguros** | Purgar/deshabilitar Telnet/texto plano | Bloquear servicios no cifrados | Deshabilitar servicios legados | Evita transmisión sin cifrar en red |
| **8. Parámetros de red del kernel (`sysctl`)** | Deshabilitar ICMP redirects (`=0`) | Endurecimiento pila TCP/IP | Configuración de red segura | Previene redirecciones de rutas maliciosas |
| **9. Actualizaciones automáticas / parches** | Actualizaciones de seguridad automáticas | Parches controlados y críticos | Windows Update / parches | Cierra vulnerabilidades conocidas |
| **10. Verificación periódica y baseline** | Revisión periódica y estado deseado | Cumplimiento continuo verificable | Políticas SCT/GPO/auditoría | Detecta deriva de configuración |

---

## 3. Matriz Control - Configuración - Evidencia y Mapeo a Marcos

| Control / Dominio | Configuración Aplicada | Evidencia | Mapeo Marcos y ATT&CK |
| :--- | :--- | :--- | :--- |
| **SSH endurecido** (root off, clave, `00-hardening.conf`) | `00-hardening.conf`, `sshd_config`, `authorized_keys` | CSV inicial/final; capturas SSH | CIS v8 (4.7/5.4/6.x), NIST 800-53 (AC-6, AC-17, IA-2), ISO 27001, ATT&CK (T1078/T1110) |
| **Firewall de host** (UFW / Windows Firewall) | Política `deny incoming`, `allow 22/tcp` (y `8080` en LNX01) | CSV final; estado `ufw status` | CIS v8 (4.4/4.5), NIST 800-53 (SC-7), ISO 27001, ATT&CK (T1046) |
| **Auditoría y fuerza bruta** (`auditd`, `fail2ban`) | Servicios habilitados y activos | CSV final; estado `systemctl` / `auditd` | CIS v8 (8.2/13.x), NIST 800-53 (AU-2, AU-12, AC-7, SI-4), ATT&CK (T1078/T1110) |
| **Kernel `sysctl` y vigencia contraseñas** | `/etc/sysctl.d/99-hardening.conf`; `PASS_MAX_DAYS=90` | CSV final; salida `sysctl` y `login.defs` | CIS v8 (4.1/5.2), NIST 800-53 (CM-6, IA-5), ISO 27001, ATT&CK (T1557) |
| **Eliminación de protocolos inseguros** (`telnet`) | Purga de `telnet` / `inetutils-telnet` | CSV inicial/final y salida de purga | CIS v8 (4.8), NIST 800-53 (CM-7), ISO 27001, ATT&CK (T1040) |
| **Automatización, cron y publicación reportes** | `os-audit.sh`, `Invoke-OSAudit.ps1`, cron `02:00`, Nginx:`8080` | CSV, resumen, Lynis, `git log` y capturas | CIS v8 (Control 4), NIST 800-53 (CM-2, CM-6), ISO 27001 |

---

## 4. Registro de Excepciones Justificadas (Para Firma del CIO / Docente)

| ID / Excepción | Alcance | Justificación Operativa | Controles Compensatorios | Aprobación CIO |
| :--- | :--- | :--- | :--- | :--- |
| **EXC-01:** `ip_forward` activo en host/Docker | SRV-LNX01 / colector Docker | Requerido por red de contenedores para publicar reportes | Red aislada y firewall restrictivo | Pendiente firma |
| **EXC-02:** Puerto `8080/tcp` para reportes | SRV-LNX01 / dashboard Nginx | Acceso centralizado a reportes de cumplimiento | Contenedor sin privilegios, `read_only` y `cap_drop: ALL` | Pendiente firma |
| **EXC-03:** Hallazgos Lynis fuera de los 20 controles | SRV-LNX01 / SRV-LNX02 / scanner | Sugerencias de particiones, malware scanner o plugins | Aceptadas como mejoras futuras; 20 controles cubiertos | Pendiente firma |

* **Firma del 'CIO' / Docente:** ___________________________
* **Fecha:** ____ / ____ / 2026

---

## 5. Matriz de Riesgos del Escenario (Farmacias del Istmo - 35 Sucursales)

| Riesgo Identificado | Probabilidad | Impacto | Nivel | Tratamiento / Mitigación |
| :--- | :--- | :--- | :--- | :--- |
| **R-01:** Desviación de configuración entre sucursales | Alto | Alto | **Crítico** | Baseline estandarizada, `os-audit.sh` / `Invoke-OSAudit.ps1` y cron diario |
| **R-02:** Compromiso de credenciales / fuerza bruta | Alto | Medio | **Alto** | Claves SSH ED25519, desactivar contraseña/root y control de intentos |
| **R-03:** Exposición de servicios o texto plano | Medio | Alto | **Alto** | Firewall por defecto denegar y purga de protocolos inseguros (Telnet) |
| **R-04:** Falta de trazabilidad ante auditoría PCI DSS | Alto | Medio | **Alto** | `auditd`, registros de auditoría y respaldo de reportes en Git |

---

## 6. Registro Cronológico de las 20 Evidencias Iniciales (Git & Diagnóstico Linux)

1. **Captura 01 (`22:26:55`):** Creación de la estructura de carpetas del repositorio (`docs`, `windows`, `linux`, `dashboard/html`, `dashboard/reports`) en PowerShell.
2. **Captura 02 (`22:28:11`):** Primer intento de `git init` antes de tener Git instalado en el sistema (error `CommandNotFoundException`).
3. **Captura 03 (`22:33:59`):** Instalación de Git `2.56.1` mediante `winget` / instalador en el equipo anfitrión Windows.
4. **Captura 04 (`22:36:46`):** Reintento de `git init` y verificación de estado con `git status` tras instalar Git.
5. **Captura 05 (`22:37:29`):** Inicialización de repositorio Git (`Initialized empty Git repository`) en `farmacias-istmo-compliance` sobre la rama `master`.
6. **Captura 06 (`22:38:14`):** Preparación de archivos en `docs/` (`comparativa-controles.md` y `registro-excepciones.md`) y primer intento de commit sin identidad de autor.
7. **Captura 07 (`22:39:05`):** Configuración de identidad de usuario y correo en Git (`user.name` y `user.email`) para habilitar los commits.
8. **Captura 08 (`22:40:55`):** Primer commit (`Inicio del proyecto y documentos en docs`), segundo commit de scripts y revisión de historial con `git log --oneline`.
9. **Captura 09 (`22:42:25`):** Creación y commit (`Agrega scripts iniciales de auditoria Linux y Windows`) de `linux/os-audit.sh` y `windows/Invoke-OSAudit.ps1` (controles `WIN-11` a `WIN-15` y salida CSV).
10. **Captura 10 (`22:44:11`):** Estado de repositorio y commit de scripts de auditoría Linux/Windows en el repositorio de cumplimiento.
11. **Captura 11 (`23:02:36`):** Creación de `dashboard/html/index.html` y `dashboard/docker-compose.yml` para tablero en Nginx, commit en Git y verificación con `git log --oneline`.
12. **Captura 12 (`23:12:07`):** Toma de instantánea inicial en la máquina virtual (`Instantánea 1` / descripción `00-base-limpia`) antes de aplicar cambios.
13. **Captura 13 (`23:29:50`):** Inicio de escaneo inicial con Lynis en host Linux (`nicole09@ubuntu-scanner`) revisando herramientas del sistema, plugins y binarios.
14. **Captura 14 (`23:30:01`):** Continuación de auditoría Lynis: revisión PAM, cifrado de volúmenes, paquetes (`needrestart` instalado, `fail2ban` no instalado) y 29 servicios activos.
15. **Captura 15 (`23:31:13`):** Revisión en Lynis de módulos de USB (`usb-storage` no deshabilitado), almacenamiento, NFS, servicios de nombres (`/etc/hosts`) y gestores de paquetes.
16. **Captura 16 (`23:37:09`):** Cierre del diagnóstico inicial con Lynis `3.1.6` en `nicole09@ubuntu-scanner` (Firewall, Intrusion software y Malware scanner en `[X]`).
17. **Captura 17 (`23:39:03`):** Aplicación de endurecimiento en Linux: UFW activo (OpenSSH permitido), `auditd` habilitado y activo, y `unattended-upgrades` verificado.
18. **Captura 18 (`23:46:28`):** Medición en Lynis `3.1.6` mostrando `hardening_index=57` en `nicole09@ubuntu-scanner`.
19. **Captura 19 (`23:48:09`):** Comandos de endurecimiento SSH (`PermitRootLogin no`, `PermitEmptyPasswords no`, `chmod 600`), permisos de `/etc/shadow` (`640`), activación de `auditd` y UFW activo.
20. **Captura 20 (`23:55:31`):** Verificación de salida de Lynis `3.1.6` mostrando `hardening_index=57` en `nicole09@ubuntu-scanner`.

---

## 7. Documentación Técnica: SRV-LNX01 (Servidor Matriz / Colector Web)

* **Sistema operativo:** Ubuntu Server 24.04 LTS
* **Dirección IP:** `192.168.207.133`
* **Usuario administrativo:** `san`

### 7.1 Evolución de Cumplimiento (SRV-LNX01)

| Herramienta / Indicador | Estado Inicial | Estado Final | Variación |
| :--- | :--- | :--- | :--- |
| **`os-audit.sh` (Controles aprobados)** | 10/20 PASS (50%) | 19/20 PASS (95%) | +45 puntos porcentuales |
| **Lynis (Hardening Index)** | 58/100 | 67/100 | +9 puntos |
| **Servicio de reportes web** | Inexistente | Activo en puerto 8080 (contenedor sin privilegios) | Operativo con aislamiento |
| **Verificación periódica (`cron`)** | Sin programar | Ejecución diaria automática a las `02:00` | Detección continua de desviaciones |

### 7.2 Procedimiento Técnico Paso a Paso (SRV-LNX01)

#### Paso 1: Autenticación SSH mediante llave criptográfica ED25519
```powershell
type "$env:USERPROFILE\.ssh\id_ed25519.pub" | ssh san@192.168.207.133 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
ssh -o BatchMode=yes san@192.168.207.133 "echo llave_ok"
```
* **Función:** Transfiere la llave pública ED25519 hacia `~/.ssh/authorized_keys`, restringe permisos (`700` y `600`) y verifica el acceso no interactivo.
* **Justificación:** Mitiga ataques de fuerza bruta y relleno de credenciales sobre SSH.

#### Paso 2: Endurecimiento del servicio SSH (`sshd`)
```bash
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh
```
* **Función:** Rechaza inicios de sesión con contraseña y bloquea el acceso directo de `root`, validando la sintaxis con `sshd -t`.

#### Paso 3: Filtrado de red perimetral local con UFW
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 8080/tcp
sudo ufw --force enable
sudo ufw status verbose
```
* **Función:** Deniega por defecto todo el tráfico entrante, autorizando únicamente `22/tcp` (SSH) y `8080/tcp` (publicación de reportes).

#### Paso 4: Protección contra fuerza bruta con Fail2ban
```bash
sudo apt-get update && sudo apt-get install -y fail2ban
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd
```

#### Paso 5: Registro de eventos y auditoría del núcleo con `auditd`
```bash
sudo apt-get install -y auditd audispd-plugins
sudo systemctl enable --now auditd
sudo auditctl -s
```

#### Paso 6: Política de vigencia de contraseñas y eliminación de protocolos inseguros
```bash
sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
sudo apt-get purge -y telnet inetutils-telnet
```

#### Paso 7: Despliegue de servidor web de reportes sin privilegios (Docker Compose)
```bash
mkdir -p ~/nginx-reportes /srv/reportes/srv-lnx01

cat << 'EOF' > ~/nginx-reportes/default.conf
server {
    listen 8080;
    location / {
        root /usr/share/nginx/html;
        autoindex on;
    }
}
EOF

cat << 'EOF' > ~/nginx-reportes/docker-compose.yml
services:
  reportes:
    image: nginxinc/nginx-unprivileged:stable-alpine
    container_name: reportes-cumplimiento
    ports:
      - "8080:8080"
    volumes:
      - /srv/reportes:/usr/share/nginx/html:ro
      - ./default.conf:/etc/nginx/conf.d/default.conf:ro
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped
EOF

cd ~/nginx-reportes && sudo docker compose up -d && sudo docker ps
```

#### Paso 8: Auditoría final de cumplimiento y extracción de evidencias
```bash
mkdir -p ~/reportes/final
sudo ~/os-audit.sh ~/reportes/final
sudo lynis audit system --no-colors | tee ~/reportes/final/lynis_srv-lnx01.txt
sudo cp /var/log/lynis-report.dat ~/reportes/final/lynis-report_$(hostname).dat
sudo chown -R san:san ~/reportes/final
cp ~/reportes/final/* /srv/reportes/srv-lnx01/
```
Respaldo hacia el equipo anfitrión desde PowerShell:
```powershell
scp san@192.168.207.133:~/reportes/final/* C:\reto6\evidencias\final\
```

#### Paso 9: Automatización de verificación periódica mediante `cron`
```bash
sudo crontab -l 2>/dev/null | grep -v "os-audit.sh" | { cat; echo "0 2 * * * /home/san/os-audit.sh /home/san/reportes/cron && chown -R san:san /home/san/reportes/cron && cp /home/san/reportes/cron/* /srv/reportes/srv-lnx01/"; } | sudo crontab -
sudo crontab -l
```

---

## 8. Documentación Técnica: SRV-LNX02 (Sucursal Desalineada)

* **Sistema operativo:** Ubuntu Server 24.04.5 LTS
* **Dirección IP:** `192.168.207.130` (DHCP, NAT)
* **Usuario administrativo:** `san`
* **Rol:** Sucursal desalineada a propósito (clon vinculado de SRV-LNX01)

### 8.1 Evolución de Cumplimiento (SRV-LNX02)

| Herramienta / Indicador | Estado Inicial | Estado Final | Variación |
| :--- | :--- | :--- | :--- |
| **`os-audit.sh` (controles PASS)** | 10/20 (50%) | 20/20 (100%) | +50 puntos porcentuales |
| **Lynis (Hardening Index)** | 56/100 | 67/100 | +11 puntos |
| **Pruebas de Lynis ejecutadas** | 255 | 259 | +4 pruebas |
| **Verificación periódica (`cron`)** | Sin programar | Diaria a las `02:00`, `root`, script en `/usr/local/bin` | Detección continua de desviaciones |
| **Acceso SSH** | Contraseña + root permitidos | Solo llave ED25519, root denegado | Menor superficie de ataque |
| **Servicio de reportes web (Nginx)** | No aplica | No aplica | Los reportes se centralizan en SRV-LNX01 |

### 8.2 Controles Iniciales en FAIL y Remediación (SRV-LNX02)

| ID | Control | Valor Inicial | Valor Final | CIS v8 | NIST 800-53 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C01** | SSH `PermitRootLogin = no` | `yes` | `no` | 4.7 / 5.4 | AC-6, AC-17 |
| **C02** | SSH `PasswordAuthentication = no` | `yes` | `no` | 4.7 / 6.x | IA-2, IA-5, AC-17 |
| **C03** | SSH `MaxAuthTries` bajo | `6` | `3` | 4.1 | AC-7, CM-6 |
| **C04** | SSH `X11Forwarding = no` | `yes` | `no` | 4.8 | CM-7 |
| **C05** | UFW activo | `inactive` | `active (22/tcp)` | 4.4 / 4.5 | SC-7 |
| **C06** | `auditd` activo | `inactive` | `active` | 8.2 | AU-2, AU-12 |
| **C09** | `fail2ban` activo | `inactive` | `active` | 13.x / 8.x | AC-7, SI-4 |
| **C16** | `accept_redirects = 0` | `1` | `0` | 4.1 | CM-6, SC-7 |
| **C18** | `PASS_MAX_DAYS <= 90` | `99999` | `90` | 5.2 | IA-5 |
| **C19** | `telnet` no instalado | `instalado` | `purgado` | 4.8 | CM-7 |

### 8.3 Procedimiento Técnico Paso a Paso (SRV-LNX02)

#### Fase A: Diagnóstico Inicial (`antes`)
```bash
# Paso 1: Instalar script en ruta segura propiedad de root
ls ~/os-audit.sh
sudo install -o root -g root -m 755 ~/os-audit.sh /usr/local/bin/os-audit.sh

# Paso 2: Medición inicial (10/20 PASS)
mkdir -p ~/reportes/inicial
sudo /usr/local/bin/os-audit.sh ~/reportes/inicial

# Paso 3: Listar controles en FAIL y ejecutar diagnóstico con Lynis
grep FAIL ~/reportes/inicial/srv-lnx02_*.csv | cut -d, -f2,3,5
sudo apt-get update && sudo apt-get install -y lynis
sudo lynis audit system --no-colors | tee ~/reportes/inicial/lynis_srv-lnx02.txt
sudo cp /var/log/lynis-report.dat ~/reportes/inicial/lynis-report_$(hostname).dat
sudo chown -R san:san ~/reportes
```
Respaldo inicial desde PowerShell:
```powershell
scp "san@192.168.207.130:~/reportes/inicial/*" C:\reto6\evidencias\inicial\
```

#### Fase B: Endurecimiento (`remediación`)
```bash
# Paso 6: Endurecimiento SSH y corrección de archivos en /etc/ssh/sshd_config.d/
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
sudo sed -i 's/^#\?X11Forwarding.*/X11Forwarding no/' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh

# Verificar configuración efectiva e identificar archivos que anulan valores
sudo sshd -T | grep -Ei "passwordauthentication|permitrootlogin|maxauthtries|x11forwarding"
sudo grep -rEi "PasswordAuthentication|PermitRootLogin" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/

# Corregir archivos en sshd_config.d y fijar prioridad con 00-hardening.conf
sudo sed -i 's/^\s*#\?\s*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config.d/99-lab.conf
sudo sed -i 's/^\s*#\?\s*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config.d/50-cloud-init.conf
printf 'PasswordAuthentication no\nPermitRootLogin no\nMaxAuthTries 3\nX11Forwarding no\n' | sudo tee /etc/ssh/sshd_config.d/00-hardening.conf
sudo sshd -t && sudo systemctl reload ssh

# Paso 7: Firewall UFW
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw --force enable
sudo ufw status

# Paso 8: fail2ban, auditd, sysctl, PASS_MAX_DAYS y purga de telnet
sudo apt-get install -y fail2ban auditd audispd-plugins
sudo systemctl enable --now fail2ban auditd
printf 'net.ipv4.conf.all.accept_redirects=0\nnet.ipv4.conf.default.accept_redirects=0\n' | sudo tee /etc/sysctl.d/99-hardening.conf
sudo sysctl --system
sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/' /etc/login.defs
sudo apt-get purge -y telnet inetutils-telnet
systemctl is-active fail2ban auditd

# Paso 9: Tarea programada en cron (diaria a las 02:00)
sudo crontab -l 2>/dev/null | grep -v "os-audit.sh" | { cat; echo "0 2 * * * /usr/local/bin/os-audit.sh /home/san/reportes/cron && chown -R san:san /home/san/reportes/cron"; } | sudo crontab -
sudo crontab -l
```

#### Fase C: Medición Final (`después`) y Respaldo
```bash
mkdir -p ~/reportes/final ~/reportes/intermedio
sudo /usr/local/bin/os-audit.sh ~/reportes/final
sudo lynis audit system --no-colors | tee ~/reportes/final/lynis_srv-lnx02.txt
sudo cp /var/log/lynis-report.dat ~/reportes/final/lynis-report_$(hostname).dat
sudo chown -R san:san ~/reportes

# Separar mediciones intermedias previas a corregir sshd_config.d (18/20) y generar final limpia (20/20)
mv ~/reportes/final/srv-lnx02*.csv* ~/reportes/intermedio/
sudo /usr/local/bin/os-audit.sh ~/reportes/final
sudo chown -R san:san ~/reportes
cat ~/reportes/final/srv-lnx02_*.csv.resumen.txt
```
Respaldo hacia el PC desde PowerShell:
```powershell
scp -r "san@192.168.207.130:~/reportes/final" C:\reto6\evidencias\
scp -r "san@192.168.207.130:~/reportes/intermedio" C:\reto6\evidencias\
```

---

## 9. Estructura del Repositorio GitHub

```text
repositorio-reto6/
├── scripts/
│   ├── os-audit.sh
│   └── cron/
│       └── os-audit.cron
├── config/
│   └── srv-lnx02/
│       ├── 00-hardening.conf
│       └── 99-hardening.conf
├── evidencias/
│   └── srv-lnx02/
│       ├── inicial/
│       ├── intermedio/
│       ├── final/
│       └── capturas/
└── docs/
    └── SRV-LNX02_Documentacion_Tecnica.pdf
```

### Comandos de Publicación en Git
```powershell
cd C:\reto6
git add evidencias/srv-lnx02 docs/SRV-LNX02_Documentacion_Tecnica.pdf
git commit -m "SRV-LNX02: baseline inicial 10/20 y final 20/20, Lynis 56 a 67"
git tag -a lnx02-hardening-final -m "SRV-LNX02 endurecida"
git push origin main --tags
```
*(Nota: No subir llaves privadas `id_ed25519` sin `.pub`, contraseñas, archivos `.vmdk` ni imágenes ISO).*
````[cite: 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43]
