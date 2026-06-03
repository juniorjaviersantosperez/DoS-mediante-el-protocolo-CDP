# 🛡️ DoS mediante el protocolo CDP — Documentación Técnica

**Autor:** Junior Javier Santos Perez  
**Matrícula:** 2024-1599  
**Fecha:** 03 de junio de 2026  
**Herramienta:** `cdp_flood.py`  
**Plataforma de laboratorio:** GNS3 + Kali Linux 2025.3

---

## 📋 Tabla de Contenidos

1. [Objetivo del Laboratorio](#objetivo-del-laboratorio)
2. [Objetivo del Script](#objetivo-del-script)
3. [Parámetros Utilizados](#parámetros-utilizados)
4. [Requisitos para el Uso de la Herramienta](#requisitos-para-el-uso-de-la-herramienta)
5. [Descripción del Funcionamiento del Script](#descripción-del-funcionamiento-del-script)
6. [Documentación de la Red](#documentación-de-la-red)
7. [Topología](#topología)
8. [Capturas de Pantalla](#capturas-de-pantalla)
9. [Medidas de Mitigación / Contramedidas](#medidas-de-mitigación--contramedidas)

---

## 🎯 Objetivo del Laboratorio

Demostrar de forma práctica y controlada la ejecución de un ataque de tipo **CDP Flood (DoS)** sobre infraestructura de red Cisco simulada en GNS3, con el fin de:

- Comprender el impacto de un ataque de inundación CDP en dispositivos de capa 2.
- Observar el comportamiento del CPU y la tabla CDP del switch bajo condiciones de ataque.
- Desarrollar conciencia sobre vulnerabilidades en protocolos propietarios de Cisco.
- Proponer e implementar contramedidas efectivas para mitigar el ataque.

---

## 🐍 Objetivo del Script

El script `cdp_flood.py` tiene como objetivo ejecutar un ataque de **denegación de servicio (DoS)** mediante el envío masivo de frames CDP falsificados hacia un switch Cisco. El propósito técnico es:

- Saturar la **tabla de vecinos CDP** del switch con entradas falsas.
- Agotar la **memoria RAM** disponible para el proceso CDP.
- Elevar el uso del **CPU** del dispositivo objetivo.
- Provocar degradación del servicio o, en el mejor caso del atacante, un posible reinicio del dispositivo.

---

## ⚙️ Parámetros Utilizados

| Parámetro        | Valor                              | Descripción                                              |
|------------------|------------------------------------|----------------------------------------------------------|
| Interfaz         | `eth0`                             | Interfaz de red del atacante usada para el envío         |
| MAC destino      | `01:00:0c:cc:cc:cc`                | Dirección multicast CDP estándar de Cisco                |
| Pool de frames   | `2,000`                            | Cantidad de frames pre-generados en memoria              |
| Hilos de envío   | `4`                                | Número de threads paralelos para maximizar throughput    |
| Método           | AF_PACKET socket crudo (sin Scapy) | Envío directo a nivel de socket para mayor velocidad     |
| Velocidad pico   | ~41,467 pps                        | Paquetes por segundo alcanzados durante el ataque        |
| Duración total   | 67 segundos (01:07)                | Tiempo de ejecución hasta detención manual               |
| Total enviados   | 2,795,749 frames                   | Total de frames CDP falsos inyectados en la red          |

---

## 🖥️ Requisitos para el Uso de la Herramienta

### Sistema Operativo
- Kali Linux 2025.3 (o cualquier distribución Linux con soporte a raw sockets)

### Privilegios
- Ejecución como `root` o con `sudo` (necesario para AF_PACKET raw sockets)

### Dependencias Python
```bash
# No requiere Scapy ni librerías externas de terceros
# Usa únicamente módulos de la librería estándar de Python 3:
import socket
import struct
import threading
import time
import os
import random
```

### Hardware / Red
- Interfaz de red activa conectada al segmento objetivo
- Acceso al mismo dominio de broadcast que el switch víctima

### Entorno de Laboratorio
- GNS3 con imagen IOS de Cisco (Cisco IOS IOSv Layer 2 Switch)
- Kali Linux como nodo atacante
- Conectividad L2 entre el atacante y el switch objetivo

---

## 🔬 Descripción del Funcionamiento del Script

El script opera en las siguientes fases:

### Fase 1 — Pre-generación del Pool de Frames
Se generan **2,000 frames CDP** con identidades de dispositivo aleatorias (Device ID, direcciones IP, Platform, etc.), todos estructurados según el formato del protocolo CDP de Cisco. Estos frames se almacenan en memoria para evitar la sobrecarga de generación en tiempo real.

### Fase 2 — Lanzamiento Multihilo
Se crean **4 hilos de envío** (`threading.Thread`) que consumen el pool de frames de forma cíclica. Cada hilo abre un socket `AF_PACKET` de tipo crudo (`SOCK_RAW`), lo que permite inyectar frames directamente en la capa 2 sin intervención del stack TCP/IP del sistema operativo.

### Fase 3 — Envío Continuo
Cada hilo itera indefinidamente sobre el pool de frames y los envía a través de la interfaz `eth0` hacia la dirección multicast CDP `01:00:0c:cc:cc:cc`. Un hilo monitor independiente actualiza en pantalla las métricas en tiempo real: frames enviados, velocidad (pps) y tiempo transcurrido.

### Fase 4 — Finalización y Resumen
Al presionar `Ctrl+C`, el ataque se detiene limpiamente. El script imprime un **resumen del ataque** con estadísticas finales y describe los efectos esperados en el dispositivo Cisco afectado:

- Tabla CDP saturada con vecinos falsos
- Memoria RAM del dispositivo agotada
- CPU elevado procesando paquetes CDP
- Posible crash o reinicio del dispositivo

---

## 🌐 Documentación de la Red

### Tabla de Direccionamiento IP

| Nodo                          | Rol        | Interfaz | Dirección IP   | Notas                         |
|-------------------------------|------------|----------|----------------|-------------------------------|
| kali-linux-2025.3-vmware-amd64-1 | Atacante | eth0     | 10.0.99.100    | Máquina Kali Linux física/VM  |
| Clonekali-1                   | Víctima    | e0       | 10.0.99.50     | Clon de Kali Linux en GNS3    |
| SERVIDOR-KALI-1               | Servidor   | e0       | 10.0.99.150    | Servidor Kali en GNS3         |
| Switch-1                      | Switch L2  | e0, e1, e2 | N/A (L2)    | Cisco IOS IOSv Switch         |
| R1                            | Router     | f0/0     | N/A            | Router Cisco en GNS3          |

### Protocolo Explotado

| Protocolo | Tipo       | Puerto/Dirección       | Descripción                                      |
|-----------|------------|------------------------|--------------------------------------------------|
| CDP       | Propietario Cisco | Multicast `01:00:0c:cc:cc:cc` | Cisco Discovery Protocol — Layer 2, sin autenticación |

---

## 🗺️ Topología

La topología fue diseñada e implementada en **GNS3** con los siguientes componentes interconectados:

```
    [SERVIDOR-KALI-1]
    10.0.99.150 / e0
          |
          | (e0 - Switch-1)
     [Switch-1]────────────────[R1]
          |  (e2)                   f0/0
          |
     (e0 - Clonekali-1)
    [Clonekali-1 / Víctima]
    10.0.99.50

     (e1 - Switch-1)
          |
    [kali-linux-2025.3 / Atacante]
    10.0.99.100
```

> 📁 La imagen de la topología se encuentra en la carpeta `/images/` del repositorio.

---

## 📸 Capturas de Pantalla

Las capturas de pantalla se encuentran almacenadas en la carpeta **`/images/`** del repositorio.

| # | Archivo | Descripción |
|---|---------|-------------|
| 1 | `imagen_01_topologia.png` | Topología del laboratorio en GNS3 con nombre y matrícula del estudiante |
| 2 | `imagen_02_cpu_switch_baseline.png` | Estado del CPU del switch antes del ataque (baseline) — uso bajo normal |
| 3 | `imagen_03_ataque_iniciado.png` | Script `cdp_flood.py` en ejecución — ataque iniciado, 165,100 frames enviados a 39,400 pps |
| 4 | `imagen_04_cpu_switch_bajo_ataque.png` | CPU del switch bajo ataque — alerta CPUHOG del proceso CDP, uso elevado al 75% |
| 5 | `imagen_05_tabla_cdp_saturada.png` | Tabla CDP del switch con 1,729 vecinos falsos registrados |
| 6 | `imagen_06_contramedida_aplicada.png` | Aplicación de contramedida: `no cdp run` y `no cdp enable` en interfaz g0/0 |
| 7 | `imagen_07_resumen_ataque.png` | Resumen final del ataque: 2,795,749 frames enviados, velocidad promedio 41,467 pps |

---

## 🛡️ Medidas de Mitigación / Contramedidas

### 1. Deshabilitar CDP Globalmente
```cisco
Switch# configure terminal
Switch(config)# no cdp run
```
> Desactiva completamente el protocolo CDP en el dispositivo. **Recomendado** cuando CDP no es necesario operacionalmente.

### 2. Deshabilitar CDP por Interfaz
```cisco
Switch(config)# interface g0/0
Switch(config-if)# no cdp enable
```
> Permite mantener CDP activo en interfaces internas de gestión mientras se bloquea en interfaces externas o de usuario.

### 3. Aplicar Control de Tasa (Rate Limiting) en Puertos de Acceso
```cisco
Switch(config)# interface g0/3
Switch(config-if)# storm-control broadcast level 10
Switch(config-if)# storm-control action shutdown
```
> Limita el tráfico de broadcast/multicast a un porcentaje del ancho de banda del puerto.

### 4. Implementar Port Security
```cisco
Switch(config-if)# switchport mode access
Switch(config-if)# switchport port-security
Switch(config-if)# switchport port-security maximum 1
Switch(config-if)# switchport port-security violation restrict
```
> Restringe el número de MACs por puerto, limitando la efectividad del ataque.

### 5. Implementar CoPP (Control Plane Policing)
```cisco
! Limitar el procesamiento de paquetes CDP en el plano de control
Switch(config)# policy-map CDP-RATE-LIMIT
Switch(config-pmap)# class CDP-CLASS
Switch(config-pmap-c)# police 8000 bps
```
> Protege el CPU del switch limitando la tasa de paquetes de protocolo que pueden alcanzar el plano de control.

### 6. Monitoreo Continuo
```cisco
Switch# show processes cpu sorted
Switch# show cdp neighbors
Switch# show cdp traffic
```
> Permite detectar comportamientos anómalos como incremento súbito de entradas CDP o consumo elevado de CPU por el proceso CDP.

---

## 📁 Estructura del Repositorio

```
cdp-flood-attack/
├── README.md                  ← Este archivo
├── cdp_flood.py               ← Script del ataque
├── images/
│   ├── imagen_01_topologia.png
│   ├── imagen_02_cpu_switch_baseline.png
│   ├── imagen_03_ataque_iniciado.png
│   ├── imagen_04_cpu_switch_bajo_ataque.png
│   ├── imagen_05_tabla_cdp_saturada.png
│   ├── imagen_06_contramedida_aplicada.png
│   └── imagen_07_resumen_ataque.png
└── video/
    └── cdp_flood_demo.mp4     ← Video de demostración (máx. 5 min)
```

---

## ⚠️ Aviso Legal / Disclaimer

> Este laboratorio fue realizado en un entorno **completamente controlado y simulado** con fines académicos y de investigación en seguridad informática. El uso de estas técnicas fuera de entornos autorizados es ilegal y contrario a la ética profesional. El autor no se hace responsable del uso indebido de este material.

---

*Documentación generada para entrega académica — Seguridad en Redes | 2026*
