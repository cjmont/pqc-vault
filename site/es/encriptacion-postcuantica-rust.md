---
key: rust-tutorial
slug: encriptacion-postcuantica-rust
headline: Encriptación postcuántica en Rust: tutorial paso a paso
title: Encriptación postcuántica en Rust: tutorial paso a paso
description: Cifra y firma datos en Rust con criptografía postcuántica: añade el crate pqc-vault, sella un registro con X25519 y ML-KEM-768 y firma con ML-DSA-65.
tagline: De cargo add a registros cifrados y mensajes firmados, con programas que puedes compilar y ejecutar.
about: Rust (lenguaje de programación) | https://es.wikipedia.org/wiki/Rust_%28lenguaje_de_programaci%C3%B3n%29
---

## Qué vas a construir {#goal}

Un pequeño programa de Rust que cifra un registro para que solo quien tiene una clave secreta pueda leerlo, rechaza un registro que se ha movido o modificado, y firma un mensaje. El cifrado es postcuántico híbrido: X25519 y ML-KEM-768 acuerdan la clave, y AES-256-GCM cifra los datos. Necesitas Rust 1.89 o posterior.

## Paso 1: añadir el crate {#install}

```bash
cargo add pqc-vault
```

El crate y sus dependencias están escritos en Rust, así que la compilación no necesita un compilador de C. Todas las funciones reciben y devuelven bytes, y todos los fallos son un `pqc_vault::Error`.

## Paso 2: cifrar y descifrar {#encrypt}

`generate_keypair` devuelve primero la clave pública y después la clave secreta. `seal` cifra hacia la clave pública y `open` descifra con la clave secreta.

```rust
fn main() -> Result<(), pqc_vault::Error> {
    // Primero la clave pública, después la clave secreta.
    let (clave_publica, clave_secreta) = pqc_vault::generate_keypair()?;
    println!("{} {}", clave_publica.len(), clave_secreta.len()); // 1222 2438

    let registro = br#"{"nombre":"Ada Lovelace","iban":"ES9121000418450200051332"}"#;

    let sellado = pqc_vault::seal(registro, &clave_publica)?;
    println!("{}", sellado.len() - registro.len()); // 1155

    let abierto = pqc_vault::open(&sellado, &clave_secreta)?;
    assert_eq!(abierto, registro);
    Ok(())
}
```

Entrega la clave pública a todos los servicios que escriben datos. Guarda la clave secreta solo donde se leen los datos, en un gestor de secretos o un servicio de gestión de claves, y nunca en el repositorio.

## Paso 3: ligar un registro a su sitio {#aad}

Los datos asociados dicen a qué sitio pertenece un registro: el inquilino, la tabla, la fila. No se guardan en el resultado, pero el registro solo se abre con el mismo valor. Un registro copiado a otra fila se rechaza.

```rust
fn main() -> Result<(), pqc_vault::Error> {
    let (clave_publica, clave_secreta) = pqc_vault::generate_keypair()?;

    let sellado = pqc_vault::seal_with_aad(b"saldo 1250,00", &clave_publica, b"cuentas/7")?;

    // El mismo sitio abre el registro.
    let abierto = pqc_vault::open_with_aad(&sellado, &clave_secreta, b"cuentas/7")?;
    assert_eq!(abierto, b"saldo 1250,00");

    // El registro se copió a otra cuenta: se rechaza.
    let movido = pqc_vault::open_with_aad(&sellado, &clave_secreta, b"cuentas/8");
    assert!(matches!(movido, Err(pqc_vault::Error::DecryptionFailed)));
    Ok(())
}
```

## Paso 4: firmar y verificar {#sign}

Las firmas usan un par de claves aparte. También son híbridas: Ed25519 y ML-DSA-65, y las dos deben verificarse. El contexto separa los usos de una misma clave, de modo que una firma hecha para un fin no se acepta para otro.

```rust
fn main() -> Result<(), pqc_vault::Error> {
    let (clave_publica, clave_secreta) = pqc_vault::generate_signing_keypair()?;
    let mensaje = br#"{"evento":"pago.aprobado","id":"po_3301"}"#;

    let firma = pqc_vault::sign_with_context(mensaje, &clave_secreta, b"webhook")?;
    println!("{}", firma.len()); // 3379

    // `verify_with_context` responde verdadero o falso.
    let valida = pqc_vault::verify_with_context(mensaje, &firma, &clave_publica, b"webhook")?;
    assert!(valida);

    // `ensure_valid_with_context` devuelve un error, así que `?` se detiene ante una firma mala.
    pqc_vault::ensure_valid_with_context(mensaje, &firma, &clave_publica, b"webhook")?;
    Ok(())
}
```

Usa `ensure_valid` cuando una firma mala deba detener la función. Un booleano que nadie comprueba es la forma habitual de saltarse una verificación.

## Paso 5: gestionar los errores {#errors}

`open` informa del mismo error para una clave equivocada, un mensaje modificado y unos datos asociados distintos, así que un atacante no aprende nada de la diferencia. El enum `Error` no es exhaustivo, así que un `match` necesita una rama comodín.

```rust
use pqc_vault::Error;

fn leer(sellado: &[u8], clave_secreta: &[u8]) -> Option<Vec<u8>> {
    match pqc_vault::open(sellado, clave_secreta) {
        Ok(datos) => Some(datos),
        // Clave equivocada, mensaje modificado o datos asociados distintos.
        Err(Error::DecryptionFailed) => None,
        // Los bytes no son un mensaje sellado, o no son una clave.
        Err(Error::InvalidCiphertext | Error::InvalidKey) => None,
        // `Error` no es exhaustivo: deja una rama comodín para variantes futuras.
        Err(otro) => {
            eprintln!("pqc-vault: {otro}");
            None
        }
    }
}

fn main() -> Result<(), Error> {
    let (clave_publica, clave_secreta) = pqc_vault::generate_keypair()?;
    let (_, otra_secreta) = pqc_vault::generate_keypair()?;
    let sellado = pqc_vault::seal(b"secreto", &clave_publica)?;

    assert!(leer(&sellado, &clave_secreta).is_some());
    assert!(leer(&sellado, &otra_secreta).is_none());
    assert!(leer(b"esto no es un mensaje sellado", &clave_secreta).is_none());
    Ok(())
}
```

Los mensajes de error nunca contienen material de claves ni datos descifrados, así que se pueden registrar sin riesgo.

## El mismo formato en Node.js {#interop}

El paquete de npm `pqc-vault` está construido sobre este crate, y los dos escriben los mismos bytes. Un registro sellado por un servicio en Rust se abre en Node.js con la misma clave secreta, y una firma hecha en Node.js se verifica en Rust.

Las claves también son los mismos bytes en los dos lenguajes, así que un par de claves puede servir a un servicio en Rust y a otro en Node.js. El [tutorial de Node.js]({{page:node-tutorial}}) sigue los mismos pasos.

## Antes de pasar a producción {#production}

- **Separa las claves.** Los servicios que solo escriben datos necesitan la clave pública. Solo el servicio que lee tiene la clave secreta.
- **Pon nombre a tus claves.** Guarda un identificador de clave junto a cada registro sellado, para poder rotar las claves.
- **Liga los registros a su sitio.** Usa los datos asociados para el inquilino, la tabla y la fila.
- **Ten en cuenta los tamaños.** Un registro sellado ocupa 1155 bytes más que los datos, y una firma ocupa 3379 bytes.
- **Protege tus copias.** La librería borra sus propias copias del material secreto. Los bytes de la clave que recibes los proteges tú.

## Preguntas frecuentes {#faq}

### ¿Hay un crate de Rust para encriptación postcuántica?

Sí. Crates como `libcrux-ml-kem` y `ml-kem` implementan la primitiva ML-KEM. pqc-vault construye sobre las primitivas una construcción híbrida completa: acuerdo de clave, derivación de clave, cifrado autenticado, un formato de mensaje y validación de entradas.

### ¿Qué versión de Rust necesito?

Rust 1.89 o posterior. El crate y sus dependencias están escritos en Rust y no necesitan un compilador de C.

### ¿pqc-vault implementa los algoritmos por su cuenta?

No. ML-KEM-768 y ML-DSA-65 vienen de libcrux, X25519 y Ed25519 de los crates dalek, y AES-256-GCM y HKDF-SHA256 de RustCrypto. pqc-vault añade la construcción híbrida, el formato y la validación de claves.

### ¿Rust y Node.js pueden leer los datos del otro?

Sí. El crate y el paquete de npm escriben el mismo formato, y las claves son los mismos bytes en los dos. Una prueba del repositorio comprueba que los mensajes de versiones anteriores se siguen abriendo.

### ¿Los datos están a salvo frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 a la vez, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer los datos.

## Fuentes {#sources}

- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y la lista de errores
- [pqc-vault en crates.io](https://crates.io/crates/pqc-vault)
- [Referencia de la API en docs.rs](https://docs.rs/pqc-vault) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
