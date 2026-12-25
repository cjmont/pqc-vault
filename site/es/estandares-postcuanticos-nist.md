---
key: nist-standards
slug: estandares-postcuanticos-nist
headline: Estándares postcuánticos del NIST: FIPS 203, FIPS 204 y FIPS 205 explicados
title: Estándares postcuánticos del NIST: FIPS 203, 204 y 205
description: Los tres estándares postcuánticos del NIST en lenguaje claro: ML-KEM (FIPS 203), ML-DSA (FIPS 204) y SLH-DSA (FIPS 205), con tamaños, niveles y plazos.
tagline: Para qué sirve cada estándar, cuánto ocupan sus claves, qué significan las categorías de seguridad y qué plazos hay.
about: NIST Post-Quantum Cryptography Standardization | https://en.wikipedia.org/wiki/NIST_Post-Quantum_Cryptography_Standardization
---

## ¿Qué son los estándares postcuánticos del NIST? {#what}

Los estándares postcuánticos del NIST son los algoritmos de clave pública que el Instituto Nacional de Estándares y Tecnología de Estados Unidos eligió para sustituir a RSA, Diffie-Hellman y las curvas elípticas, que una computadora cuántica grande rompería. Los tres primeros se publicaron como estándares federales (FIPS) el 13 de agosto de 2024, tras un concurso público que empezó en 2016.

| Estándar | Algoritmo | Antes conocido como | Para qué sirve | Se basa en |
| --- | --- | --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM | CRYSTALS-Kyber | Acordar una clave de cifrado | Retículos |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA | CRYSTALS-Dilithium | Firmas digitales | Retículos |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA | SPHINCS+ | Firmas digitales | Funciones hash |

Estos algoritmos se usan mucho más allá de Estados Unidos. Los navegadores, SSH y las aplicaciones de mensajería ya dependen de ML-KEM para las claves de sus conexiones.

## Conjuntos de parámetros y tamaños {#sizes}

Cada estándar define varios conjuntos de parámetros. Un número más alto significa más seguridad y claves más grandes.

| Conjunto de parámetros | Categoría de seguridad | Clave pública | Clave secreta | Texto cifrado o firma |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 1 | 800 bytes | 1632 bytes | 768 bytes |
| ML-KEM-768 | 3 | 1184 bytes | 2400 bytes | 1088 bytes |
| ML-KEM-1024 | 5 | 1568 bytes | 3168 bytes | 1568 bytes |
| ML-DSA-44 | 2 | 1312 bytes | 2560 bytes | 2420 bytes |
| ML-DSA-65 | 3 | 1952 bytes | 4032 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4896 bytes | 4627 bytes |

Como comparación, una clave pública X25519 ocupa 32 bytes y una firma Ed25519 ocupa 64 bytes. SLH-DSA tiene claves pequeñas (de 32 a 64 bytes) pero firmas grandes, de 7856 a 49856 bytes, y por eso se usa sobre todo donde se firma pocas veces, como en el firmware.

El NIST recomienda ML-KEM-768 como conjunto de parámetros por defecto para el acuerdo de claves.

## Qué significan las categorías de seguridad {#categories}

El NIST clasifica cada conjunto de parámetros comparando el trabajo necesario para romperlo con el necesario para romper una primitiva simétrica conocida:

- **Categoría 1:** al menos tan difícil de romper como AES-128.
- **Categoría 2:** al menos tan difícil como encontrar una colisión en SHA-256.
- **Categoría 3:** al menos tan difícil de romper como AES-192.
- **Categoría 4:** al menos tan difícil como encontrar una colisión en SHA-384.
- **Categoría 5:** al menos tan difícil de romper como AES-256.

La comparación vale tanto frente a computadoras normales como frente a computadoras cuánticas.

## Qué viene después {#next}

El NIST ha seleccionado dos algoritmos más, y los dos estándares seguían en desarrollo cuando se publicó su informe de transición en octubre de 2026. El primero es un esquema de firma derivado de Falcon, con firmas más pequeñas que las de ML-DSA. El segundo es HQC, un mecanismo de encapsulación de claves elegido en marzo de 2025 que se basa en códigos correctores de errores y no en retículos. HQC es un respaldo por si se descubre una debilidad en ML-KEM, no un sustituto.

## Los plazos {#deadlines}

El plan de transición del NIST, el IR 8547, es definitivo desde octubre de 2026. Deja en desuso después de 2030 los algoritmos de clave pública vulnerables a la computación cuántica y los prohíbe en los estándares del NIST después de 2035. Las agencias federales de Estados Unidos deben pasar sus sistemas de alto valor y alto impacto al acuerdo de claves postcuántico antes del 31 de diciembre de 2030, y a las firmas postcuánticas antes del 31 de diciembre de 2031. Cómo planificar una migración completa está en [Migración a la criptografía postcuántica]({{page:migration}}).

![Plazos de migración postcuántica del NIST, el NCSC del Reino Unido y la Unión Europea, de 2024 a 2035.](figure:migration-deadlines)

## Usar los estándares desde el código {#use}

[pqc-vault]({{page:index}}) usa los conjuntos de parámetros de categoría 3, ML-KEM-768 y ML-DSA-65, cada uno combinado con un algoritmo clásico. Se ve en el tamaño de sus claves: una clave pública de cifrado son los 1184 bytes de ML-KEM-768 más una clave X25519 de 32 bytes y una cabecera de 6 bytes.

```js
import { generateKeypair, generateSigningKeypair } from "pqc-vault";

const cifrado = await generateKeypair();
console.log(cifrado.publicKey.length); // 1222 = 6 + 32 (X25519) + 1184 (ML-KEM-768)

const firma = await generateSigningKeypair();
console.log(firma.publicKey.length); // 1990 = 6 + 32 (Ed25519) + 1952 (ML-DSA-65)
```

## Preguntas frecuentes {#faq}

### ¿Qué es FIPS 203?

FIPS 203 es el estándar del NIST que especifica ML-KEM, un mecanismo de encapsulación de claves derivado de CRYSTALS-Kyber. Dos partes lo usan para acordar una clave secreta por un canal público, y no se conoce ningún ataque cuántico contra él. Más detalles en [ML-KEM explicado]({{page:ml-kem}}).

### ¿Qué es FIPS 204?

FIPS 204 especifica ML-DSA, un algoritmo de firma digital derivado de CRYSTALS-Dilithium. Es el sustituto postcuántico de uso general para las firmas RSA y de curva elíptica. Más detalles en [Firmas digitales postcuánticas]({{page:ml-dsa}}).

### ¿Qué es FIPS 205?

FIPS 205 especifica SLH-DSA, un algoritmo de firma derivado de SPHINCS+ cuya seguridad depende solo de funciones hash. Sus firmas son mucho más grandes que las de ML-DSA, así que sirve como alternativa conservadora donde se firma pocas veces.

### ¿Qué conjunto de parámetros debo usar?

Lo habitual es ML-KEM-768 para el acuerdo de claves y ML-DSA-65 para las firmas. El NIST recomienda ML-KEM-768 por defecto, y los dos están en la categoría de seguridad 3.

### ¿Los estándares del NIST son solo para Estados Unidos?

No. Son públicos y se pueden implementar libremente, y son los que han adoptado los navegadores, SSH, las aplicaciones de mensajería y la mayoría de las librerías criptográficas. Las agencias de otros países publican sus propias guías, y la mayoría acepta estos algoritmos.

## Fuentes {#sources}

- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [FIPS 204: estándar de firma digital basado en retículos modulares](https://csrc.nist.gov/pubs/fips/204/final) (en inglés)
- NIST, [FIPS 205: estándar de firma digital sin estado basado en hashes](https://csrc.nist.gov/pubs/fips/205/final) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- NIST, [el NIST publica sus tres primeros estándares definitivos de cifrado postcuántico](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards) (en inglés)
- NIST, [el NIST selecciona HQC como quinto algoritmo de cifrado postcuántico](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption) (en inglés)
