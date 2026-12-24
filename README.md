<div align="center">


<img src="img/logo.png" alt="Blockpass" width="400" height="auto">

</div>

<h1 align="center">Blockpass</h1>


<p>
  <strong>Tu administrador de contraseñas privado, seguro y 100% local para cualquier distribución de Linux.</strong><br>
  Guarda contraseñas, códigos 2FA, usuarios, sitios web y notas directamente desde tu terminal, sin nube, sin suscripciones y sin depender de terceros.
</p>

---

<h2 align="center">¿Qué es Blockpass?</h2>

**Blockpass** es una bóveda de contraseñas que funciona directamente en la terminal con una interfaz clara, cálida (en tonos ámbar, naranja y amarillo) y fácil de navegar con el teclado.

Cada vez que lo abres, te pide tu **usuario** y tu **contraseña maestra**. Toda tu información se guarda únicamente en tu equipo dentro de un archivo cifrado, y puedes llevar tus contraseñas a otra computadora usando la función integrada de exportación e importación cifrada.

### Lo que puedes hacer con Blockpass

- **Guardar contraseñas con información opcional**: solo la contraseña es obligatoria; puedes añadir título, nombre de usuario o correo, sitio web, etiquetas, marcar favoritos y escribir notas.
- **Generar contraseñas seguras al instante**: crea contraseñas aleatorias complejas o frases fáciles de recordar (*passphrases*) con medidor visual de fortaleza.
- **Códigos 2FA (verificación en dos pasos)**: guarda tus claves de autenticación en dos pasos (código Base32 o enlace `otpauth://...`) y consulta el código de 6 u 8 dígitos actualizándose en vivo.
- **Historial automático de contraseñas**: si cambias la contraseña de una cuenta, Blockpass guarda automáticamente la anterior en el historial de esa entrada para que nunca la pierdas por accidente.
- **Exportar e importar entre equipos**: genera una copia cifrada (`.bpe`) de todos tus datos. Al importarla en otra bóveda o en otra computadora, Blockpass exige las **credenciales de inicio de sesión asociadas a los datos exportados** y te permite decidir cómo manejar duplicados.
- **Autodestrucción configurable**: define un límite máximo de intentos fallidos de inicio de sesión; si alguien supera ese límite, Blockpass elimina permanentemente la bóveda y sus respaldos automáticos locales.
- **Respaldos locales automáticos y cambio de credenciales**: crea copias cifradas automáticas antes de cambios importantes (como borrar o importar) y te permite cambiar tu usuario o contraseña maestra cuando lo necesites.

---

<h2 align="center">¿Qué tan seguras están tus contraseñas?</h2>

Blockpass está diseñado para que tus datos permanezcan protegidos incluso si alguien logra copiar tu archivo de bóveda.

| Capa de protección | Cómo protege tu información |
| :--- | :--- |
| **100% local y sin internet** | Blockpass no tiene servidores, cuentas en la nube ni conexiones de red. Tus contraseñas jamás salen de tu computadora. |
| **Cifrado completo (sin pistas visibles)** | No solo se cifran las contraseñas: también van cifrados los títulos, nombres de usuario, sitios web, notas, etiquetas y códigos 2FA. Quien abra el archivo solo verá datos ilegibles. |
| **Protección contra fuerza bruta (`Argon2id`)** | Tu usuario y tu contraseña maestra se combinan juntos para construir la llave que abre la bóveda usando un algoritmo diseñado para resistir intentos masivos con tarjetas gráficas y hardware especializado. |
| **Detección de manipulaciones (`XChaCha20-Poly1305`)** | El cifrado autenticado verifica la integridad de todo el archivo. Si alguien altera aunque sea un solo carácter del archivo, o se equivoca en el usuario o la contraseña, el acceso se rechaza sin dar pistas sobre qué falló. |
| **Sin puertas traseras ni bypass** | No existe una "pantalla de verificación" que pueda saltarse: sin el usuario y la contraseña correctos, la llave de descifrado literalmente no existe y los datos no pueden leerse. |
| **Protección mientras lo usas** | Las contraseñas permanecen ocultas en pantalla (`•••••`), la memoria sensible se limpia al bloquear o salir, se bloquean volcados de memoria del sistema y el archivo se guarda con permisos privados (solo legible por tu usuario). |
| **Limpieza automática del portapapeles y auto-bloqueo** | Al copiar una contraseña, Blockpass limpia el portapapeles automáticamente tras unos segundos (sin borrar nada distinto que hayas copiado después) y bloquea la bóveda tras un tiempo sin actividad. |
| **Autodestrucción por límite de intentos** | Si activas un límite (por ejemplo, 5 intentos), el conteo de fallos se conserva aunque cierren y vuelvan a abrir el programa. Al llegar al límite, se destruyen tanto la bóveda principal como todos sus respaldos automáticos locales. |

> **Importante — Buenas prácticas de seguridad:**
> - **No hay opción de "Olvidé mi contraseña"**: por diseño, nadie (ni el propio programa) puede recuperar tus datos si olvidas tu usuario o contraseña maestra.
> - **Haz exportaciones periódicas (`.bpe`)** y guárdalas en un lugar seguro (por ejemplo, una memoria USB), especialmente si activas la autodestrucción.
> - Ningún administrador local puede protegerte si tu computadora ya está infectada con un programa espía (keylogger) o si un atacante tiene control total (`root`) mientras escribes tu contraseña.

---

<h2 align="center">Dependencias por Distribución de Linux</h2>

Blockpass compila a un único archivo ejecutable independiente (compatible con cualquier distribución Linux). Solo necesitas instalar herramientas básicas para **compilarlo** y, de forma opcional pero recomendada, una pequeña utilidad para **copiar al portapapeles**.

### 1. Herramientas básicas y portapapeles según tu distribución

Elige el comando correspondiente a tu sistema:

#### Arch Linux / Manjaro / EndeavourOS
```bash
# Herramientas para compilar
sudo pacman -S --needed git base-devel make

# Portapapeles (elige el que use tu escritorio)
sudo pacman -S --needed wl-clipboard   # Si usas Wayland (Hyprland, Sway, GNOME/KDE Wayland)
sudo pacman -S --needed xclip          # Si usas X11 (bspwm, i3, XFCE, GNOME/KDE X11)
```

#### Ubuntu / Debian / Linux Mint / Pop!_OS
```bash
# Herramientas para compilar
sudo apt update && sudo apt install -y git build-essential make curl

# Portapapeles (elige según tu escritorio)
sudo apt install -y wl-clipboard       # Wayland
sudo apt install -y xclip              # X11
```

#### Fedora / RHEL / Rocky / AlmaLinux
```bash
# Herramientas para compilar
sudo dnf install -y git gcc make curl

# Portapapeles (elige según tu escritorio)
sudo dnf install -y wl-clipboard       # Wayland
sudo dnf install -y xclip              # X11
```

#### openSUSE (Tumbleweed / Leap)
```bash
# Herramientas para compilar
sudo zypper install -y git gcc make curl

# Portapapeles (elige según tu escritorio)
sudo zypper install -y wl-clipboard    # Wayland
sudo zypper install -y xclip           # X11
```

#### Alpine Linux
```bash
# Herramientas para compilar
sudo apk add git build-base make curl

# Portapapeles (opcional)
sudo apk add wl-clipboard              # Wayland
sudo apk add xclip                     # X11
```

#### Void Linux
```bash
# Herramientas para compilar
sudo xbps-install -S git base-devel make curl

# Portapapeles (elige según tu escritorio)
sudo xbps-install -S wl-clipboard      # Wayland
sudo xbps-install -S xclip             # X11
```

> **¿Usas SSH, `tmux` o no tienes entorno gráfico?** No necesitas instalar `wl-clipboard` ni `xclip`. Blockpass puede copiar usando el soporte integrado de terminales modernas (OSC 52) o mostrarte la contraseña temporalmente en pantalla pulsando `v`.

### 2. Instalar Rust (igual en todas las distribuciones)

Si aún no tienes Rust instalado en tu sistema, ejecútalo una sola vez:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup default stable
```

*(Opcional, recomendado para generar un binario 100% portable entre distintas distros Linux)*:
```bash
rustup target add x86_64-unknown-linux-musl
```

---

<h2 align="center">Instalación Paso a Paso</h2>

### Paso 1: Descargar el proyecto

```bash
git clone https://github.com/TU_USUARIO/Blockpass.git
cd Blockpass
```

*(Si ya tienes la carpeta `Blockpass` descargada en tu equipo, solo entra a ella con `cd Blockpass`.)*

### Paso 2: Compilar e instalar el comando `blockpass`

#### Opción A — Instalar para tu usuario (recomendada, sin `sudo`)

```bash
make build
```

Esto compila el ejecutable optimizado y crea automáticamente el comando `blockpass` en `~/.local/bin/blockpass`.

- Si ya tenías la terminal abierta, refresca los comandos disponibles:
  - En **Zsh**: ejecuta `rehash`
  - En **Bash**: ejecuta `hash -r`
- Si al escribir `blockpass` tu terminal dice *"command not found"*, añade `~/.local/bin` a tu archivo de configuración (`~/.zshrc` en Zsh o `~/.bashrc` en Bash):
  ```bash
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
  # (Si usas Bash, cambia ~/.zshrc por ~/.bashrc)
  ```

#### Opción B — Instalar para todos los usuarios del sistema

```bash
sudo make install-global
```

Instala el comando directamente en `/usr/local/bin/blockpass`, una ruta que ya viene activa por defecto en prácticamente todas las distribuciones de Linux.

### Actualizar o desinstalar

```bash
# Actualizar tras descargar una nueva versión
git pull && make build

# Desinstalar el comando de tu usuario
make uninstall

# Si instalaste de forma global
sudo rm -f /usr/local/bin/blockpass
```

---

<h2 align="center">Cómo Usar Blockpass</h2>

### 1. Abrir el programa

Desde cualquier terminal, escribe:

```bash
blockpass
```

También puedes iniciarlo con opciones adicionales si lo necesitas:

| Comando | Para qué sirve |
| :--- | :--- |
| `blockpass` | Abre tu bóveda principal (`~/.local/share/blockpass/vault.bpv`). |
| `blockpass --vault ~/trabajo.bpv` | Crea o abre una bóveda independiente en la ruta que elijas. |
| `blockpass --theme dark` | Cambia el tema visual (`auto`, `dark` o `light`). |
| `blockpass --ascii` | Usa solo caracteres básicos ASCII (ideal para consolas sin fuentes Unicode). |
| `NO_COLOR=1 blockpass` | Abre Blockpass en modo monocromo sin colores. |

---

### 2. Primer inicio: crear tu bóveda

La primera vez que ejecutes `blockpass`, verás el asistente para crear tu bóveda:

1. **Usuario**: escribe el nombre de usuario que usarás para entrar. No se guarda en texto visible en el archivo; forma parte de tu clave de seguridad.
2. **Contraseña maestra**: elige una contraseña o frase fuerte de al menos 8 caracteres (verás una barra de fortaleza en tiempo real; pulsa `Ctrl+R` si deseas ver lo que escribes).
3. **Confirmar contraseña maestra**: escríbela nuevamente para evitar errores de dedo.
4. **Autodestrucción (límite de intentos fallidos)**: escribe `0` para desactivarla, o un número entre `3` y `100` (por ejemplo, `5`). Si alguien falla esa cantidad de veces al iniciar sesión, toda la bóveda y sus respaldos automáticos locales se eliminarán de forma irreversible.
5. Pulsa **`Enter`** para crear tu bóveda cifrada.

En los siguientes inicios, Blockpass te pedirá directamente tu **usuario** y **contraseña maestra** para desbloquearla.

---

### 3. Guardar, buscar y copiar contraseñas

Una vez dentro de tu bóveda verás la lista de tus credenciales a la izquierda y el detalle de la seleccionada a la derecha (si tu ventana es estrecha, se muestra una vista a la vez: `Enter` abre el detalle y `Esc` regresa a la lista).

- **Guardar una nueva contraseña (`n`)**:
  - Solo la **Contraseña** es obligatoria.
  - Puedes añadir opcionalmente **Título**, **Nombre de usuario/correo**, **Sitio web**, **Etiquetas** (separadas por comas, ej. `trabajo, banco`), **Secreto 2FA**, marcar como **Favorito** (`Espacio`) y escribir **Notas**.
  - Pulsa **`Ctrl+G`** dentro del formulario para abrir el **Generador de contraseñas** y rellenar el campo automáticamente con una contraseña segura.
  - Pulsa **`Ctrl+S`** para guardar.
- **Buscar rápidamente (`/`)**: escribe cualquier parte del título, usuario, sitio web o notas. Para filtrar por etiqueta escribe `#etiqueta` (por ejemplo, `#trabajo`). Pulsa `Esc` para limpiar la búsqueda.
- **Copiar datos**: selecciona una entrada y pulsa **`c`** para copiar la contraseña, **`u`** para el usuario, **`w`** para el sitio web o **`t`** para el código 2FA actual.
- **Ver la contraseña en pantalla (`v`)**: muestra u oculta la contraseña de la entrada seleccionada (se vuelve a ocultar automáticamente al cambiar de entrada).
- **Ver historial de contraseñas (`h`)**: consulta, revela o copia contraseñas anteriores guardadas automáticamente cada vez que editas una entrada.

---

### 4. Agregar códigos 2FA (verificación en dos pasos)

Al crear (`n`) o editar (`e`) una credencial, en el campo **2FA TOTP** puedes pegar:
- La clave secreta que te da el servicio (por ejemplo, `JBSWY3DPEHPK3PXP`), o
- El enlace completo `otpauth://totp/...`.

Blockpass validará el formato al momento y, al guardar, mostrará el código actual de 6 u 8 dígitos junto con su barra de cuenta regresiva en el panel de detalle. Pulsa **`t`** para copiar el código al portapapeles.

---

### 5. Exportar e importar tus contraseñas

#### Exportar todos tus datos (`x`)
1. Pulsa **`x`** desde la pantalla principal.
2. Elige la ruta y nombre del archivo a crear (por ejemplo, `~/respaldo-blockpass.bpe`).
3. Confirma tu contraseña maestra actual y pulsa **`Enter`**.

El archivo `.bpe` generado está **completamente cifrado** y protegido con tus credenciales de inicio de sesión actuales.

#### Importar datos guardados (`i`)
1. Abre la bóveda donde deseas recibir las contraseñas y pulsa **`i`**.
2. Escribe la ruta del archivo `.bpe` que quieres importar.
3. Ingresa el **usuario** y la **contraseña de inicio de sesión relacionados a los datos exportados** y pulsa **`Enter`**.
4. Blockpass verificará la autenticidad del archivo y te mostrará un resumen con cuántas entradas son nuevas y cuántas son posibles duplicadas.
5. Elige con `←`/`→` o `Espacio` cómo manejar duplicados (**Omitir duplicados**, **Conservar ambos** o **Sobrescribir existentes**) y pulsa **`Enter`** para finalizar.

---

### 6. Ajustes, cambio de credenciales y respaldos (`s`)

Pulsa **`s`** para abrir el panel de ajustes y muévete entre sus 3 pestañas con `Ctrl+1`, `Ctrl+2` y `Ctrl+3`:

- **Seguridad (`Ctrl+1`)**: cambia en cualquier momento el límite de intentos de autodestrucción (`0` = desactivado o `3..100`), los minutos de auto-bloqueo por inactividad, los segundos de limpieza automática del portapapeles y el tema visual (`Ámbar Auto`, `Ámbar Oscuro` o `Ámbar Claro`).
- **Credenciales (`Ctrl+2`)**: cambia tu usuario o tu contraseña maestra; Blockpass volverá a cifrar toda la bóveda automáticamente.
- **Respaldos (`Ctrl+3`)**: consulta los últimos 3 respaldos cifrados locales creados automáticamente, crea uno manual con **`b`** o restaura uno seleccionado pulsando **`Enter`**.

---

<h2 align="center">Guía Rápida de Atajos de Teclado</h2>

| Tecla | Acción |
| :--- | :--- |
| `↑` / `↓` o `j` / `k` | Moverse por la lista o desplazar el panel de detalle |
| `Tab` / `Enter` | Cambiar entre lista y detalle (en pantallas estrechas abre el detalle) |
| `/` | Buscar por título, usuario, sitio, notas o `#etiqueta` |
| `f` / `*` | Filtrar solo favoritos / marcar o quitar favorito |
| `n` / `e` / `d` | Nueva credencial / Editar seleccionada / Eliminar |
| `c` / `u` / `w` / `t` | Copiar contraseña / usuario / sitio web / código 2FA |
| `v` | Mostrar u ocultar temporalmente la contraseña |
| `h` | Abrir el historial de contraseñas anteriores |
| `g` | Abrir el generador de contraseñas (`Ctrl+G` dentro del formulario) |
| `x` / `i` | Exportar archivo cifrado (`.bpe`) / Importar `.bpe` |
| `s` | Abrir ajustes, cambio de credenciales y respaldos locales |
| `L` | Bloquear la bóveda al instante (limpia claves de la memoria) |
| `?` | Abrir ayuda, estado de seguridad y registro de alertas |
| `q` o `Ctrl+C` | Salir de forma segura |

---

<h2 align="center">Preguntas Frecuentes y Solución de Problemas</h2>

**Escribo `blockpass` y la terminal dice "command not found"**
- Ejecuta `make build` dentro de la carpeta del proyecto.
- Si ya tenías la terminal abierta, ejecuta `rehash` (en Zsh) o `hash -r` (en Bash).
- Si sigue sin aparecer, verifica que `~/.local/bin` esté en tu `PATH`, o instala globalmente con `sudo make install-global`.

**¿Dónde se guardan mis contraseñas?**
- Por defecto en `~/.local/share/blockpass/vault.bpv` (y sus respaldos cifrados automáticos en `~/.local/share/blockpass/backups/`).
- Todos los archivos tienen permisos privados para que otros usuarios del equipo no puedan leerlos.

**Al copiar una contraseña no se pega en otra aplicación**
- Asegúrate de tener instalado `wl-clipboard` (si usas Wayland) o `xclip` (si usas X11) siguiendo la sección de dependencias de tu distro. Mientras tanto, siempre puedes pulsar `v` para ver la contraseña en pantalla.

**¿Puedo llevar mi binario de Blockpass a otra distribución de Linux sin volver a compilar?**
- Sí. Si instalaste el target `x86_64-unknown-linux-musl` antes de ejecutar `make build`, el ejecutable generado en `target/x86_64-unknown-linux-musl/release/blockpass` es completamente independiente y funciona directamente en cualquier distribución Linux de 64 bits.
