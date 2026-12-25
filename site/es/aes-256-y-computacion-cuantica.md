---
key: aes-256-quantum
slug: aes-256-y-computacion-cuantica
headline: ¿AES-256 es seguro frente a la computación cuántica? Cifrado simétrico, hashes y el algoritmo de Grover
title: ¿AES-256 es seguro frente a la computación cuántica?
description: AES-256 se considera seguro frente a las computadoras cuánticas. Qué hace el algoritmo de Grover y por qué el punto débil es cómo se entrega la clave AES.
tagline: Qué le hace una computadora cuántica a AES y a las funciones hash, y dónde está la verdadera debilidad de un sistema cifrado con AES.
about: Advanced Encryption Standard | https://en.wikipedia.org/wiki/Advanced_Encryption_Standard
---

## La respuesta corta {#answer}

Sí. AES-256 se considera seguro frente a las computadoras cuánticas. El mejor ataque cuántico conocido, el algoritmo de Grover, reduce el trabajo de encontrar una clave de 256 bits de 2 elevado a 256 operaciones a unas 2 elevado a 128, que sigue estando muy lejos de lo alcanzable.

Lo que una computadora cuántica rompe es el paso de clave pública que entrega la clave AES: RSA, Diffie-Hellman y las curvas elípticas. Una clave AES-256 acordada con uno de ellos solo es tan segura como ese intercambio.

## Qué hace el algoritmo de Grover {#grover}

El algoritmo de Grover, publicado por Lov Grover en 1996, busca entre N posibilidades en unos pasos iguales a la raíz cuadrada de N. Aplicado a un cifrado, encuentra una clave de n bits en unas 2 elevado a n/2 evaluaciones cuánticas del cifrado, donde una computadora normal necesita unas 2 elevado a n.

Sobre el papel, eso reduce a la mitad la longitud efectiva de la clave. En la práctica el ataque es peor para el atacante de lo que sugiere esa cifra:

- **No se paraleliza bien.** Repartir la búsqueda entre muchas computadoras cuánticas gana mucho menos que en una búsqueda clásica.
- **Cada paso es caro.** Cada uno de esos pasos es un cálculo completo de AES sobre cúbits con corrección de errores, y los pasos se ejecutan uno tras otro durante todo el ataque.
- **El NIST espera poco de él.** La orientación del NIST es que el algoritmo de Grover muy probablemente dará poca o ninguna ventaja para atacar AES.

![Seguridad de AES-128, AES-192 y AES-256 en bits, frente a una computadora clásica y frente al algoritmo de Grover.](figure:grover-security)

## Los algoritmos simétricos frente a una computadora cuántica {#table}

| Algoritmo | Tamaño de clave o de salida | Frente al algoritmo de Grover, sobre el papel | Veredicto |
| --- | --- | --- | --- |
| AES-128 | Clave de 128 bits | Unos 64 bits | El NIST lo sigue aceptando. AES-256 da más margen |
| AES-192 | Clave de 192 bits | Unos 96 bits | Resiste |
| AES-256 | Clave de 256 bits | Unos 128 bits | Resiste |
| ChaCha20 | Clave de 256 bits | Unos 128 bits | Resiste |
| SHA-256 | Salida de 256 bits | Unos 128 bits frente a preimágenes | Resiste |
| SHA-384, SHA-512, SHA-3 | Salida de 256 bits o más | 128 bits o más frente a preimágenes | Resisten |
| HMAC-SHA256, HKDF-SHA256 | Claves de 256 bits | Unos 128 bits | Resisten |

## Dónde está la verdadera debilidad {#weakness}

Los datos casi nunca están protegidos solo por AES. Algo entrega o protege la clave AES, y normalmente es un algoritmo de clave pública:

- **En una conexión**, la clave AES sale de un intercambio de claves como ECDH. Si se rompe el intercambio, se conoce la clave.
- **En los datos guardados**, la clave AES suele estar envuelta con una clave pública RSA o de curva elíptica, en un sistema de gestión de claves o en el propio archivo.
- **En una copia de seguridad o una exportación**, la misma clave envuelta viaja con los datos.

Una computadora cuántica ataca ese paso con el algoritmo de Shor y nunca toca AES. Eso es también lo que hace posible [capturar ahora, descifrar después]({{page:harvest-now-decrypt-later}}).

## Qué hacer {#do}

- **Mantén AES-256** para los datos. No hace falta sustituirlo.
- **Prefiere claves de 256 bits** a las de 128 bits para los datos que deben seguir siendo secretos durante muchos años.
- **Sustituye el intercambio de claves o el envoltorio de claves** por ML-KEM, o por un híbrido de ML-KEM y X25519.
- **Usa un modo autenticado** como AES-256-GCM, para que los datos modificados se rechacen.

## AES-256 con un intercambio de claves postcuántico {#use}

[pqc-vault]({{page:index}}) cifra los datos con AES-256-GCM y acuerda la clave con X25519 y ML-KEM-768 a la vez, así que la clave no queda expuesta por romper una curva elíptica.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

// Para cada mensaje se deriva una clave AES-256-GCM nueva.
const primero = await seal(Buffer.from("extracto 2026-12"), publicKey);
const segundo = await seal(Buffer.from("extracto 2026-12"), publicKey);
console.log(primero.equals(segundo)); // false

console.log((await open(primero, secretKey)).toString()); // extracto 2026-12
```

## Preguntas frecuentes {#faq}

### ¿Puede una computadora cuántica romper AES-256?

No se conoce ningún ataque que lo consiga. El algoritmo de Grover deja a AES-256 con unos 128 bits de seguridad, que se consideran seguros, y el ataque es más difícil de ejecutar de lo que sugiere esa cifra.

### ¿AES-128 es seguro frente a la computación cuántica?

El NIST sigue aceptando AES-128 y espera que el algoritmo de Grover dé poca o ninguna ventaja práctica contra él. Su margen es menor, así que la recomendación habitual para los datos que deben seguir siendo secretos mucho tiempo es AES-256.

### ¿Tengo que sustituir AES por un cifrado postcuántico?

No. No existe un sustituto postcuántico de AES porque no hace falta. La criptografía postcuántica sustituye a los algoritmos de clave pública: el intercambio de claves y las firmas.

### ¿SHA-256 y SHA-3 son seguros frente a la computación cuántica?

Sí. Las funciones hash pierden algo de fortaleza sobre el papel frente al algoritmo de Grover, pero SHA-256, SHA-384, SHA-512 y SHA-3 conservan un margen amplio, y el NIST no ha pedido sustituirlas.

### Si AES-256 es seguro, ¿para qué necesito cifrado postcuántico?

Porque la clave AES tiene que llegar al otro lado, o guardarse, y ese paso usa criptografía de clave pública. Si usa RSA o curvas elípticas, una computadora cuántica recupera la clave AES sin atacar AES en absoluto.

## Fuentes {#sources}

- Lov Grover, [un algoritmo mecánico-cuántico rápido para la búsqueda en bases de datos](https://arxiv.org/abs/quant-ph/9605043) (en inglés)
- NIST, [criptografía postcuántica: preguntas frecuentes](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- NIST, [IR 8105: informe sobre criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8105/final) (en inglés)
