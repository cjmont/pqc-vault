---
key: python-tutorial
slug: encriptacion-postcuantica-python
requires: pypi
headline: Encriptación postcuántica en Python: tutorial paso a paso
title: Encriptación postcuántica en Python: tutorial paso a paso
description: Cifra y firma datos en Python con criptografía postcuántica. Instala pqc-vault, sella un registro con ML-KEM-768, gestiona errores y firma con ML-DSA-65.
tagline: De pip install a registros cifrados y mensajes firmados, con código que puedes copiar y ejecutar.
about: Python | https://es.wikipedia.org/wiki/Python
---

## Qué vas a construir {#goal}

Un pequeño programa en Python que cifra un registro para que solo lo lea quien tiene la clave secreta, rechaza un registro que se movió o se modificó, y firma un mensaje. El cifrado es híbrido postcuántico: X25519 y ML-KEM-768 acuerdan la clave, y AES-256-GCM cifra los datos. Necesitas Python 3.9 o superior.

## Paso 1: instalar {#install}

```bash
pip install pqc-vault
```

El paquete se importa como `pqc_vault`. Trae ruedas (wheels) ya compiladas para Linux (glibc y musl, así que funciona en Alpine), macOS y Windows, en x64 y arm64, de modo que no se compila nada al instalar. No tiene dependencias e incluye anotaciones de tipos.

## Paso 2: crear un par de claves {#keys}

Un par de claves tiene una clave pública, que cifra, y una clave secreta, que descifra. Créalo una vez y guarda las dos mitades en sitios distintos.

```python
import base64

import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()
print(len(clave_publica), len(clave_secreta))  # 1222 2438

# Las claves son bytes. Guárdalas como texto base64, por ejemplo en un gestor de secretos.
guardada = base64.b64encode(clave_secreta).decode()
recuperada = base64.b64decode(guardada)

# La clave pública siempre se puede recalcular a partir de la secreta.
print(pqc_vault.public_key_from_secret(recuperada) == clave_publica)  # True
```

Entrega la clave pública a todos los servicios que escriben datos. Guarda la clave secreta solo donde se leen, en un gestor de secretos o en un servicio de gestión de claves, y nunca en el repositorio.

## Paso 3: cifrar y descifrar un registro {#encrypt}

`seal` cifra para la clave pública y `open` descifra con la clave secreta. Los datos asociados, `aad`, dicen a qué lugar pertenece el registro. No se guardan en el resultado, pero el registro solo se abre con el mismo valor.

```python
import json

import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()

registro = json.dumps({"nombre": "Ada Lovelace", "iban": "ES9121000418450200051332"}).encode()
aad = b"clientes/842"

sellado = pqc_vault.seal(registro, clave_publica, aad=aad)
print(len(sellado) - len(registro))  # 1155

# Guarda `sellado` en una columna binaria, o como texto base64.
abierto = pqc_vault.open(sellado, clave_secreta, aad=aad)
print(json.loads(abierto)["nombre"])  # Ada Lovelace
```

Las funciones aceptan `bytes`, `bytearray` o `memoryview` y devuelven `bytes`. Llámalas como `pqc_vault.open`, con el nombre del módulo: importar `open` por separado ocultaría la función integrada que abre archivos.

![Los bytes de un mensaje sellado por pqc-vault. La sobrecarga fija es de 1155 bytes.](figure:sealed-message)

## Paso 4: gestionar los fallos {#errors}

Todo fallo es una subclase de `PqcVaultError` con un `code` estable. `open` lanza el mismo error para una clave equivocada, un mensaje modificado y unos datos asociados distintos, así que un atacante no aprende nada de la diferencia.

```python
import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_keypair()
sellado = pqc_vault.seal(b"saldo 1250.00", clave_publica, aad=b"cuentas/7")

try:
    # El registro se copió a otra cuenta.
    pqc_vault.open(sellado, clave_secreta, aad=b"cuentas/8")
except pqc_vault.DecryptionFailedError as error:
    print("rechazado", error.code)  # rechazado ERR_PQC_DECRYPTION_FAILED
```

Un argumento de un tipo equivocado lanza `TypeError` y una opción con un valor que no existe lanza `ValueError`, como en el resto de Python.

## Paso 5: firmar y verificar {#sign}

Las firmas usan un par de claves aparte. También son híbridas: Ed25519 y ML-DSA-65, y las dos deben verificar.

```python
import json

import pqc_vault

clave_publica, clave_secreta = pqc_vault.generate_signing_keypair()
mensaje = json.dumps({"evento": "pago.aprobado", "id": "po_3301"}).encode()

firma = pqc_vault.sign(mensaje, clave_secreta, context=b"webhook")
print(len(firma))  # 3379

print(pqc_vault.verify(mensaje, firma, clave_publica, context=b"webhook"))  # True
print(pqc_vault.verify(mensaje, firma, clave_publica, context=b"factura"))  # False
```

`verify` devuelve `False` cuando una firma no verifica. No lanza ninguna excepción, así que comprueba su resultado.

## Hilos y asyncio {#async}

Las funciones son funciones bloqueantes normales, y liberan el bloqueo global del intérprete mientras trabajan, de modo que varios hilos cifran a la vez. En código asíncrono, ejecútalas en un hilo para que el bucle de eventos siga atendiendo otras peticiones.

```python
import asyncio

import pqc_vault


async def main():
    clave_publica, clave_secreta = await asyncio.to_thread(pqc_vault.generate_keypair)
    sellado = await asyncio.to_thread(pqc_vault.seal, b"hola", clave_publica)
    print(await asyncio.to_thread(pqc_vault.open, sellado, clave_secreta))  # b'hola'


asyncio.run(main())
```

## El mismo formato en Node.js y Rust {#interop}

El paquete de Python, el paquete de npm y el crate de Rust son el mismo código Rust por debajo y escriben los mismos bytes. Un registro sellado en Python se abre en Node.js y en Rust, y una firma hecha en uno verifica en los otros. El repositorio lo prueba con vectores fijos que todos los paquetes deben leer.

Los pasos son los mismos en los otros dos lenguajes: [Encriptación postcuántica en Node.js]({{page:node-tutorial}}) y [Encriptación postcuántica en Rust]({{page:rust-tutorial}}).

## ¿Y la biblioteca estándar? {#builtin}

La biblioteca estándar de Python no tiene funciones para ML-KEM ni para ML-DSA. Su módulo `ssl` usa el OpenSSL con el que está enlazado Python, y OpenSSL 3.5 y posteriores ofrecen por defecto el intercambio de claves híbrido X25519MLKEM768 en TLS 1.3. Eso protege una conexión mientras dura.

No protege lo que guardas. Para cifrar un registro que estará años en una base de datos o en un archivo necesitas la construcción de este tutorial: una encapsulación de claves postcuántica combinada con un intercambio clásico, una clave derivada, un cifrado autenticado y un formato que diga qué es cada cosa.

## Antes de producción {#production}

- **Separa las claves.** Los servicios que solo escriben datos necesitan la clave pública. Solo el servicio que lee tiene la clave secreta.
- **Pon nombre a tus claves.** Guarda un identificador de clave junto a cada registro sellado, para poder rotar las claves.
- **Liga los registros a su lugar.** Usa los datos asociados para el inquilino, la tabla y la fila.
- **Cuenta con los tamaños.** Un registro sellado ocupa 1155 bytes más que los datos, y una firma ocupa 3379 bytes.
- **No registres secretos.** Nunca escribas claves secretas ni datos descifrados en los logs. Un par de claves imprime su mitad secreta como oculta, pero custodiar los bytes es cosa tuya.

## Preguntas frecuentes {#faq}

### ¿Python admite criptografía postcuántica?

No en la biblioteca estándar, que no tiene funciones de ML-KEM ni de ML-DSA. La añaden los paquetes. pqc-vault da una construcción completa de cifrado y firma con `pip install pqc-vault`, en Python 3.9 y superiores.

### ¿Qué versiones de Python y qué plataformas admite pqc-vault?

CPython 3.9 y superiores, en Linux (glibc y musl), macOS y Windows, en x64 y arm64. Una sola rueda ya compilada por plataforma sirve para todas las versiones de Python admitidas.

### ¿Necesito Rust o un compilador de C para instalarlo?

No. Las ruedas ya están compiladas. Solo una plataforma sin rueda compila desde la distribución de código fuente, y eso requiere las herramientas de Rust.

### ¿Puedo llamarlo desde hilos y desde asyncio?

Sí. Las funciones liberan el bloqueo global del intérprete, así que los hilos las ejecutan en paralelo. Son funciones bloqueantes, así que en código asíncrono llámalas con `asyncio.to_thread`.

### ¿Python puede abrir datos que cifró Node.js, Java o Rust?

Sí. Los paquetes de Node.js, Python, Java y Rust escriben el mismo formato, así que los datos sellados por cualquiera de ellos se abren en los otros con las mismas claves, y las firmas verifican entre ellos.

### ¿Los datos están seguros frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 a la vez, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer los datos.

## Fuentes {#sources}

- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- [pqc-vault en PyPI](https://pypi.org/project/pqc-vault/)
- Python, [asyncio.to_thread](https://docs.python.org/es/3/library/asyncio-task.html#asyncio.to_thread)
- OpenSSL, [notas de la versión OpenSSL 3.5](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
