---
key: quantum-vs-post-quantum
slug: encriptacion-cuantica-vs-postcuantica
headline: Encriptación cuántica y encriptación postcuántica: en qué se diferencian y cuál necesitas
title: Encriptación cuántica vs. postcuántica: diferencias y cuál usar
description: La encriptación cuántica (QKD) comparte claves con física cuántica y hardware dedicado. La postcuántica es software que resiste los ataques cuánticos.
tagline: Dos cosas con nombres parecidos. Una necesita hardware especial, la otra es una actualización de software.
about: Quantum key distribution | https://en.wikipedia.org/wiki/Quantum_key_distribution
---

## La respuesta corta {#short}

La encriptación cuántica (o criptografía cuántica) suele referirse a la distribución cuántica de claves (QKD): dos sedes comparten una clave secreta intercambiando estados cuánticos de luz por una fibra óptica o un enlace por satélite. La encriptación postcuántica es software normal, construido sobre problemas matemáticos que las computadoras cuánticas no saben resolver, y funciona en las computadoras y las redes que ya existen.

Mucha gente dice "encriptación cuántica" cuando quiere decir un cifrado que sea seguro frente a las computadoras cuánticas. Si lo que proteges es una aplicación, una base de datos, una API o archivos guardados, eso es encriptación postcuántica.

## Comparación entre encriptación cuántica y postcuántica {#compare}

| | Encriptación cuántica (QKD) | Encriptación postcuántica |
| --- | --- | --- |
| Qué es | Compartir claves por medio de la física cuántica | Algoritmos que resisten los ataques cuánticos |
| Qué necesita | Hardware óptico y enlaces dedicados | Una actualización de software |
| Funciona por internet | No. Enlaces punto a punto de distancia limitada | Sí |
| Prueba con quién hablas | No. Necesita otro mecanismo para eso | Sí, con firmas como ML-DSA |
| Estándares | Especificaciones de ETSI y de la UIT | NIST FIPS 203, 204 y 205 |
| La seguridad se apoya en | La física, y en dispositivos que se comporten según el modelo | Problemas matemáticos difíciles |
| Uso típico | Enlaces entre unas pocas sedes fijas | Web, aplicaciones, mensajería, datos guardados |

## Qué es la encriptación cuántica {#qkd}

La distribución cuántica de claves envía los bits de una clave como estados cuánticos, normalmente de fotones individuales. Medir un estado cuántico lo altera, así que quien escucha en la línea deja un rastro que los dos extremos pueden detectar. El primer protocolo, BB84, lo publicaron Charles Bennett y Gilles Brassard en 1984.

La QKD solo distribuye claves; después los datos se cifran con un cifrado normal como AES. Tiene límites prácticos: necesita su propio hardware en los dos extremos, funciona a distancias limitadas salvo que se añadan estaciones repetidoras de confianza, por sí sola no confirma quién está al otro lado, y los dispositivos reales han tenido debilidades que la teoría no cubre.

## Qué es la encriptación postcuántica {#pqc}

La encriptación postcuántica sustituye los algoritmos de clave pública que una computadora cuántica rompería (RSA, Diffie-Hellman, curvas elípticas) por algoritmos que no se sabe que rompa. El NIST estandarizó los primeros en 2024: ML-KEM para acordar claves, y ML-DSA y SLH-DSA para firmas. Funcionan en procesadores normales.

La explicación completa está en [Encriptación postcuántica]({{page:post-quantum-encryption}}), y lo que rompe una computadora cuántica en [Computación cuántica y encriptación]({{page:quantum-computing}}).

## ¿Cuál necesitas? {#which}

Para el software y para todo lo que viaja por internet, la encriptación postcuántica. Es la única de las dos que se puede desplegar como una actualización, que funciona entre dos partes cualesquiera y que cubre también la autenticación.

Las agencias de seguridad dicen lo mismo. La NSA en Estados Unidos y el NCSC en el Reino Unido recomiendan la criptografía postcuántica como la forma de prepararse para las computadoras cuánticas, y no recomiendan depender de la QKD para ese fin. La QKD tiene su lugar en enlaces dedicados entre sedes fijas, junto a la criptografía postcuántica y no en su lugar.

## Usar encriptación postcuántica hoy {#use}

[pqc-vault]({{page:index}}) es una librería de código abierto para Node.js, el navegador, Python, Java y Rust. Combina un intercambio de claves clásico y uno postcuántico (X25519 y ML-KEM-768) y cifra los datos con AES-256-GCM:

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const cifrado = await seal(Buffer.from("pasaporte escaneado, página 1"), publicKey);
const recuperado = await open(cifrado, secretKey);

console.log(recuperado.toString()); // pasaporte escaneado, página 1
```

Se instala con `npm install pqc-vault` o `cargo add pqc-vault`. Lo demás está en la [documentación de pqc-vault]({{page:index}}).

## Preguntas frecuentes {#faq}

### ¿Es irrompible la encriptación cuántica?

Ningún sistema práctico lo es. La física en la que se basa la distribución cuántica de claves da, en teoría, una garantía fuerte para el intercambio de claves, pero los dispositivos reales han tenido fallos que un atacante podía aprovechar, y la QKD no confirma por sí sola la identidad de la otra parte.

### ¿Es lo mismo la criptografía cuántica que la criptografía postcuántica?

No. La criptografía cuántica usa física cuántica, y en la práctica significa distribución cuántica de claves con hardware dedicado. La criptografía postcuántica es software clásico diseñado para resistir los ataques de las computadoras cuánticas. Los nombres se parecen; las tecnologías no.

### ¿Usa una computadora cuántica la encriptación postcuántica?

No. Funciona en computadoras y teléfonos normales. El nombre describe al atacante para el que está diseñada: uno que tiene una computadora cuántica.

### ¿Qué es el cifrado resistente a la computación cuántica (quantum-safe)?

Es otro nombre de la encriptación postcuántica: un cifrado contra el que no se conoce ningún ataque cuántico eficiente. ML-KEM (FIPS 203), del NIST, es el algoritmo estándar de esa categoría para acordar claves.

### ¿Se pueden usar juntas la distribución cuántica de claves y la encriptación postcuántica?

Sí. Algunas redes usan las dos, con QKD en un enlace dedicado y algoritmos postcuánticos en todo lo demás. Para la mayoría de las aplicaciones se despliega solo la encriptación postcuántica, porque no necesita hardware especial.

## Fuentes {#sources}

- NCSC (Reino Unido), [tecnologías de seguridad cuántica](https://www.ncsc.gov.uk/whitepaper/quantum-security-technologies) (en inglés)
- NCSC (Reino Unido), [próximos pasos en la preparación para la criptografía postcuántica](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography) (en inglés)
- NIST, [proyecto de criptografía postcuántica](https://csrc.nist.gov/projects/post-quantum-cryptography) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
