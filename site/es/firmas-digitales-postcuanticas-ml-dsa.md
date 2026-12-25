---
key: ml-dsa
slug: firmas-digitales-postcuanticas-ml-dsa
headline: Firmas digitales postcuánticas: qué es ML-DSA y cómo usarlo
title: Firmas digitales postcuánticas: ML-DSA explicado
description: ML-DSA es el estándar postcuántico del NIST para firmas digitales (FIPS 204). Cómo se compara con SLH-DSA y Falcon, sus tamaños y cuándo cambiar.
tagline: El sustituto postcuántico de las firmas RSA y de curva elíptica: las opciones, los tamaños, cuándo cambiar y cómo firmar.
about: Digital signature | https://en.wikipedia.org/wiki/Digital_signature
---

## ¿Qué es una firma digital postcuántica? {#what}

Una firma digital postcuántica es una firma hecha con un algoritmo que una computadora cuántica no sabe romper. Las firmas que se usan hoy, RSA, ECDSA y Ed25519, se apoyan en problemas que el algoritmo de Shor resuelve, así que una computadora cuántica grande podría calcular una clave privada a partir de su clave pública y falsificar firmas con ella.

ML-DSA (algoritmo de firma digital basado en retículos modulares) es el sustituto de uso general. El NIST lo estandarizó en FIPS 204 en agosto de 2024, derivado de CRYSTALS-Dilithium.

## Las opciones de firma postcuántica {#options}

| Algoritmo | Estándar | Se basa en | Tamaño de la firma | Indicado para |
| --- | --- | --- | --- | --- |
| ML-DSA | FIPS 204 | Retículos | De 2420 a 4627 bytes | Uso general |
| SLH-DSA | FIPS 205 | Funciones hash | De 7856 a 49856 bytes | Alternativa conservadora donde se firma pocas veces |
| Falcon (FN-DSA) | En desarrollo | Retículos | Entre 666 y 1280 bytes aproximadamente | Donde más importa el tamaño de la firma |
| LMS y XMSS | NIST SP 800-208 | Funciones hash | Unos pocos kilobytes | Firma de firmware y software, con un control estricto del estado de la clave |

LMS y XMSS tienen estado: cada clave de un solo uso puede firmar un único mensaje, así que quien firma debe llevar la cuenta de cuáles se han usado. El NIST no los destina al uso general.

## Tamaños de ML-DSA {#sizes}

| Conjunto de parámetros | Categoría de seguridad | Clave pública | Clave secreta | Firma |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 2 | 1312 bytes | 2560 bytes | 2420 bytes |
| ML-DSA-65 | 3 | 1952 bytes | 4032 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4896 bytes | 4627 bytes |

Una clave pública Ed25519 ocupa 32 bytes y su firma 64 bytes, así que el cambio es sobre todo de tamaño. Firmar y verificar con ML-DSA es rápido en procesadores normales.

![Tamaño de las firmas en bytes: Ed25519 y RSA-2048 junto a Falcon, ML-DSA y SLH-DSA.](figure:signature-sizes)

## ¿Qué tan urgentes son las firmas? {#urgency}

Menos urgentes que el cifrado, pero no opcionales. Una firma no se puede falsificar hacia atrás en el tiempo: una firma comprobada hoy era válida hoy, pase lo que pase después. Eso distingue a las firmas de los datos cifrados, que se pueden grabar ahora y descifrar más adelante.

Lo que importa es durante cuánto tiempo hay que confiar en una clave de firma o en un objeto firmado:

- **Las firmas de vida corta**, como un reto de inicio de sesión, solo están en riesgo cuando exista una computadora cuántica.
- **Las claves de vida larga**, como los certificados raíz y las claves de firma de firmware grabadas en los dispositivos, deben seguir siendo de confianza dentro de diez o veinte años, así que deben migrar primero.
- **Los documentos firmados** que deben poder verificarse durante décadas, como contratos y registros, necesitan una firma que nadie pueda falsificar entonces.

El plan de transición del NIST deja en desuso las firmas RSA, ECDSA y EdDSA después de 2030 y las prohíbe en sus estándares después de 2035.

## Firmas híbridas {#hybrid}

Una firma híbrida son dos firmas sobre el mismo mensaje, una clásica y una postcuántica, y solo es válida si las dos se verifican. Un falsificador tendría que romper los dos algoritmos. Protege frente a una computadora cuántica y frente a un fallo que se descubra en el algoritmo más reciente o en su implementación.

## Firmar con ML-DSA en Node.js {#use}

[pqc-vault]({{page:index}}) firma con Ed25519 y ML-DSA-65 a la vez. Un contexto indica para qué es la firma, de modo que una firma hecha con un fin no se puede reutilizar para otro.

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();
const orden = Buffer.from("pagar 250,00 EUR a ES9121000418450200051332");
const contexto = Buffer.from("orden-de-pago");

const firma = await sign(orden, secretKey, { context: contexto });
console.log(firma.length); // 3379 bytes: Ed25519 + ML-DSA-65

console.log(await verify(orden, firma, publicKey, { context: contexto })); // true
console.log(await verify(orden, firma, publicKey, { context: Buffer.from("login") })); // false
```

Comprueba siempre el valor que devuelve `verify`: se resuelve a `false` cuando la firma no se verifica.

## Preguntas frecuentes {#faq}

### ¿ML-DSA es lo mismo que Dilithium?

ML-DSA es la forma estandarizada de CRYSTALS-Dilithium, publicada como FIPS 204. El NIST hizo cambios durante la estandarización, así que las firmas hechas por las implementaciones de Dilithium del concurso no se verifican con ML-DSA.

### ¿Puede una computadora cuántica falsificar una firma Ed25519 o RSA?

Una lo bastante grande podría. El algoritmo de Shor recupera la clave privada a partir de la clave pública en RSA, ECDSA y Ed25519. Ninguna computadora cuántica construida hasta ahora es capaz de hacerlo.

### ¿Por qué son tan grandes las firmas postcuánticas?

Los problemas matemáticos que resisten a las computadoras cuánticas necesitan claves y firmas más grandes que las curvas elípticas. Una firma ML-DSA-65 ocupa 3309 bytes donde Ed25519 necesita 64. Para la mayoría de las aplicaciones es aceptable. Pesa más en los protocolos que llevan muchas firmas, como las cadenas de certificados.

### ¿Debo usar ML-DSA o SLH-DSA?

ML-DSA para uso general: es rápido y sus firmas son mucho más pequeñas. SLH-DSA depende solo de funciones hash, lo que lo convierte en la opción conservadora para unas pocas firmas de vida larga, como las de firmware.

### ¿Qué es el contexto de una firma?

Un contexto es una etiqueta corta, de hasta 255 bytes, que queda ligada a la firma. La verificación solo tiene éxito con el mismo contexto, así que una firma hecha para un inicio de sesión no se puede presentar como una orden de pago.

## Fuentes {#sources}

- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
- NIST, [FIPS 205: estándar de firma digital sin estado basado en hashes](https://csrc.nist.gov/pubs/fips/205/final) (en inglés)
- NIST, [SP 800-208: recomendación para esquemas de firma con estado basados en hashes](https://csrc.nist.gov/pubs/sp/800/208/final) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- [Falcon](https://falcon-sign.info/), el esquema de firma del que se deriva FN-DSA (en inglés)
