---
key: ml-kem
slug: ml-kem-y-kyber
headline: ML-KEM explicado: qué es, cómo funciona y en qué se diferencia de Kyber
title: ML-KEM y Kyber: qué es ML-KEM y qué cambió
description: ML-KEM es el estándar postcuántico del NIST para acordar claves (FIPS 203). Cómo funciona un KEM, sus tamaños y por qué no es compatible con Kyber.
tagline: El estándar postcuántico para acordar claves: cómo funciona, cuánto ocupa y qué cambió respecto a Kyber.
about: Kyber | https://en.wikipedia.org/wiki/Kyber
---

## ¿Qué es ML-KEM? {#what}

ML-KEM (mecanismo de encapsulación de claves basado en retículos modulares) es el algoritmo postcuántico que el NIST estandarizó en FIPS 203 para acordar una clave secreta por un canal público. Sustituye a los intercambios de claves que una computadora cuántica rompería: el transporte de claves con RSA, Diffie-Hellman y Diffie-Hellman de curva elíptica. Se derivó de CRYSTALS-Kyber, el algoritmo que ganó el concurso del NIST.

No se conoce ningún ataque cuántico contra él. Su seguridad se apoya en el problema de aprendizaje con errores sobre módulos (Module-LWE), un problema sobre retículos para el que no se conoce ningún algoritmo eficiente, ni en computadoras normales ni en cuánticas.

## Cómo funciona un mecanismo de encapsulación de claves {#kem}

Un mecanismo de encapsulación de claves (KEM) tiene tres operaciones:

- **Generación de claves.** El destinatario crea una clave pública de encapsulación y una clave secreta de desencapsulación, y publica la primera.
- **Encapsulación.** El remitente usa la clave pública para producir dos cosas: un texto cifrado, que se envía, y un secreto compartido de 32 bytes, que se guarda.
- **Desencapsulación.** El destinatario usa la clave secreta y el texto cifrado para calcular el mismo secreto compartido de 32 bytes.

Después, el secreto compartido alimenta una función de derivación de claves, y la clave derivada cifra los datos con un cifrado simétrico como AES-256-GCM. Un KEM nunca cifra los datos directamente.

## Conjuntos de parámetros {#sizes}

| Conjunto de parámetros | Categoría de seguridad | Clave de encapsulación | Clave de desencapsulación | Texto cifrado |
| --- | --- | --- | --- | --- |
| ML-KEM-512 | 1 | 800 bytes | 1632 bytes | 768 bytes |
| ML-KEM-768 | 3 | 1184 bytes | 2400 bytes | 1088 bytes |
| ML-KEM-1024 | 5 | 1568 bytes | 3168 bytes | 1568 bytes |

El NIST recomienda ML-KEM-768 por defecto. Es el conjunto de parámetros que usan TLS 1.3 en los navegadores y OpenSSH, combinado con X25519.

![Bytes que se intercambian para acordar una clave con X25519 y con cada conjunto de parámetros de ML-KEM.](figure:key-agreement-bytes)

## ML-KEM frente a Kyber: qué cambió {#kyber}

ML-KEM es Kyber con unos pocos cambios hechos durante la estandarización. Bastan para que los dos produzcan resultados distintos:

| | Kyber (ronda 3) | ML-KEM (FIPS 203) |
| --- | --- | --- |
| Secreto compartido | Se deriva con un hash de una clave intermedia junto con el texto cifrado | Se entrega directamente, siempre de 32 bytes |
| Aleatoriedad de la encapsulación | Se pasa por un hash antes de usarla | Se usa tal como se genera |
| Comprobación de entradas | No se exige | Hay que comprobar la clave de encapsulación y la de desencapsulación |
| Generación de claves | La semilla se expande sola | El conjunto de parámetros se mezcla en la expansión de la semilla |
| Es compatible con | Otras implementaciones de Kyber | Otras implementaciones de ML-KEM |

Una implementación de Kyber y una de ML-KEM no pueden comunicarse entre sí, ni siquiera con el mismo nivel de seguridad. Las librerías y los protocolos que incorporaron Kyber durante el concurso se han pasado, o se están pasando, a ML-KEM. Los sistemas nuevos deben usar ML-KEM.

## Por qué se usa en modo híbrido {#hybrid}

ML-KEM es más reciente que las curvas elípticas a las que sustituye, así que la mayoría de los despliegues lo ejecutan junto con X25519 y derivan la clave de los dos. Los datos siguen a salvo si uno de los dos resiste. Los detalles están en [Cifrado híbrido postcuántico]({{page:hybrid-encryption}}).

## Usar ML-KEM-768 desde Node.js {#use}

[pqc-vault]({{page:index}}) envuelve ML-KEM-768, X25519 y AES-256-GCM en dos funciones. `seal` hace la encapsulación y cifra, y `open` hace la desencapsulación y descifra. La implementación de ML-KEM viene de libcrux, que está formalmente verificada, y las dos claves se comprueban como exige FIPS 203.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const sellado = await seal(Buffer.from("transferencia 0042"), publicKey);
console.log(sellado.length - 18); // 1155 bytes añadidos: clave X25519, texto cifrado ML-KEM, nonce, etiqueta, cabecera

console.log((await open(sellado, secretKey)).toString()); // transferencia 0042
```

## Preguntas frecuentes {#faq}

### ¿ML-KEM es lo mismo que Kyber?

No exactamente. ML-KEM es la forma estandarizada de CRYSTALS-Kyber, publicada como FIPS 203 en agosto de 2024. Los cambios son pequeños, pero los dos no son compatibles entre sí.

### ¿ML-KEM es seguro frente a computadoras cuánticas?

No se conoce ningún ataque cuántico contra ML-KEM, y el NIST lo estandarizó con ese fin. Ningún algoritmo de clave pública tiene una prueba de que sea irrompible, y esa es una de las razones por las que suele desplegarse junto con un algoritmo clásico.

### ¿Basta con ML-KEM-768 o debo usar ML-KEM-1024?

ML-KEM-768 es el valor por defecto que recomienda el NIST y está en la categoría de seguridad 3, comparable a AES-192. ML-KEM-1024 da la categoría 5 con claves y textos cifrados más grandes. Algunas políticas gubernamentales para los sistemas más sensibles, como la suite CNSA 2.0 de la NSA, exigen ML-KEM-1024.

### ¿Puede ML-KEM cifrar un mensaje directamente?

No. ML-KEM solo produce un secreto compartido. El mensaje se cifra con un cifrado simétrico usando una clave derivada de ese secreto, que es lo que hace por ti una librería como pqc-vault.

### ¿Qué tan rápido es ML-KEM?

En tiempo de cálculo es comparable a un intercambio de claves de curva elíptica, y a menudo más rápido. El coste está en el tamaño: unos 1,2 kB la clave pública y 1,1 kB el texto cifrado con ML-KEM-768.

## Fuentes {#sources}

- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos modulares](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- IETF, [acuerdo de claves híbrido postcuántico ECDHE-MLKEM para TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) (en inglés)
- OpenSSH, [criptografía postcuántica](https://www.openssh.com/pq.html) (en inglés)
- [libcrux](https://github.com/cryspen/libcrux), la implementación formalmente verificada que usa pqc-vault
