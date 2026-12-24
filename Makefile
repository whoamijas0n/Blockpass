APP := blockpass
MUSL_TARGET := x86_64-unknown-linux-musl
PREFIX ?= $(HOME)/.local
BIN_DIR ?= $(PREFIX)/bin
CARGO_FLAGS ?=

# Detect whether the static musl target is installed; fallback gracefully to native release.
HAS_MUSL := $(shell rustup target list --installed 2>/dev/null | grep -qx '$(MUSL_TARGET)' && echo 1 || echo 0)

ifeq ($(HAS_MUSL),1)
BUILD_CMD := cargo build --release --target $(MUSL_TARGET) $(CARGO_FLAGS)
BIN_PATH := target/$(MUSL_TARGET)/release/$(APP)
else
BUILD_CMD := cargo build --release $(CARGO_FLAGS)
BIN_PATH := target/release/$(APP)
endif

.PHONY: all build compile install install-global uninstall test check clean help

all: build

## Compila el binario estático e instala el comando 'blockpass' en ~/.local/bin
build: install

## Solo compila el binario optimizado sin instalarlo en el PATH
compile:
	@echo "==> Compilando $(APP) ($(BIN_PATH))..."
	$(BUILD_CMD)

## Instala el binario en $(BIN_DIR)/blockpass (por defecto ~/.local/bin/blockpass, sin sudo)
install: compile
	@mkdir -p "$(BIN_DIR)"
	@install -m 755 "$(BIN_PATH)" "$(BIN_DIR)/$(APP)"
	@echo "==> Comando '$(APP)' instalado en $(BIN_DIR)/$(APP)"
	@case ":$$PATH:" in \
		*":$(BIN_DIR):"*) \
			echo "==> Listo: ya puedes ejecutar '$(APP)' desde cualquier terminal." ;; \
		*) \
			echo ""; \
			echo "AVISO: '$(BIN_DIR)' aún no está en tu PATH actual."; \
			echo "Para usar el comando '$(APP)' directamente, añade esta línea a tu ~/.zshrc o ~/.bashrc:"; \
			echo "    export PATH=\"\$$HOME/.local/bin:\$$PATH\""; \
			echo "O instala globalmente para todos los usuarios con:"; \
			echo "    sudo make install-global"; ;; \
	esac

## Instala el comando globalmente en /usr/local/bin/blockpass (requiere sudo)
install-global: compile
	install -Dm755 "$(BIN_PATH)" "/usr/local/bin/$(APP)"
	@echo "==> Comando '$(APP)' instalado globalmente en /usr/local/bin/$(APP)"

## Elimina el atajo/binario instalado
uninstall:
	@rm -f "$(BIN_DIR)/$(APP)"
	@echo "==> Eliminado $(BIN_DIR)/$(APP)"

## Ejecuta toda la suite de pruebas (criptografía, estados, snapshots TUI y PTY real)
test:
	cargo test $(CARGO_FLAGS)
	cargo build $(CARGO_FLAGS)
	python3 tests/pty_lifecycle.py ./target/debug/$(APP)

## Verificación estricta de lints con Clippy
check:
	cargo clippy --all-targets $(CARGO_FLAGS) -- -D warnings

clean:
	cargo clean

help:
	@echo "Objetivos disponibles:"
	@echo "  make build           Compila el binario estático e instala el comando 'blockpass' en ~/.local/bin"
	@echo "  make compile         Solo compila el binario sin instalarlo"
	@echo "  make install         Instala en \$$(BIN_DIR)/blockpass (por defecto ~/.local/bin)"
	@echo "  make install-global  Instala en /usr/local/bin/blockpass (requiere sudo)"
	@echo "  make uninstall       Elimina el comando instalado"
	@echo "  make test            Ejecuta pruebas unitarias, de estado, snapshots y PTY real"
	@echo "  make check           Ejecuta Clippy con -D warnings"
	@echo "  make clean           Limpia artefactos de compilación"
