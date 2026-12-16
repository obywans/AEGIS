# Guía rápida

A.E.G.I.S. vigila un ordenador Linux o un Mac (macOS en versión preliminar), detecta problemas de seguridad y explica cada uno con palabras sencillas.

> Use A.E.G.I.S. solo en sistemas propios o con permiso escrito.

## Instalar

```sh
git clone https://github.com/obywans/AEGIS.git && cd AEGIS
sudo apt-get install -y python3-venv     # Debian/Ubuntu
sudo python3 -m venv /opt/aegis
sudo /opt/aegis/bin/pip install .
sudo ln -sf /opt/aegis/bin/aegis /usr/local/bin/aegis
```

En macOS no use `apt-get`. Instale antes Python 3.11 o posterior (python.org o Homebrew). Los pasos de macOS están en [INSTALL.md](INSTALL.md#macos-preview).

## Usar

```sh
sudo aegis scan                          # analizar el equipo
sudo aegis findings                      # ver los hallazgos abiertos
sudo aegis analyze <id> --lang es        # explicación (IA local o base de conocimiento)
sudo aegis guide <id> --lang es          # guía de 10 secciones
sudo aegis shield block-ip <IP> --finding <id>             # simulación: no cambia nada
sudo aegis shield block-ip <IP> --finding <id> --confirm   # aplicar
sudo aegis verify <id>                   # comprobar
sudo aegis shield rollback <id-acción>   # deshacer
sudo aegis report --lang es --simple     # informe sencillo
sudo aegis serve --show-token            # panel web en http://127.0.0.1:8742
```

## Qué significa cada hallazgo

- **Gravedad**: info, baja, media, alta, crítica.
- **Confianza**: cuánta seguridad tiene la regla (0-100 %).
- **Tipo**: anomalía (algo raro), sospechoso (coincide con un patrón de ataque), mala configuración, vulnerabilidad o integridad (cambió un archivo protegido).

Un hallazgo no es un ataque confirmado. Usted decide con las evidencias.

## Seguridad

- Todos los datos se quedan en el equipo (`/var/lib/aegis`). Sin telemetría.
- La IA solo explica. No puede ejecutar nada.
- Cada defensa se simula primero, queda en el registro de auditoría y se puede deshacer.
