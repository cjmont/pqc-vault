---
key: post-quantum-encryption
slug: encriptacion-postcuantica
headline: Encriptación postcuántica: qué es y cómo empezar a usarla
title: Encriptación postcuántica: qué es y cómo usarla hoy
description: La encriptación postcuántica protege los datos frente a un atacante con una computadora cuántica. Algoritmos del NIST (ML-KEM, ML-DSA), modo híbrido y cómo usarla hoy.
tagline: Cifrado que sigue siendo seguro cuando el atacante tiene una computadora cuántica. Qué es, qué algoritmos son estándar y cómo usarlo hoy.
about: Post-quantum cryptography | https://en.wikipedia.org/wiki/Post-quantum_cryptography
---

## ¿Qué es la encriptación postcuántica? {#what}

La encriptación postcuántica es un cifrado construido sobre problemas matemáticos que ni las computadoras normales ni las computadoras cuánticas saben resolver de forma eficiente. Funciona en el hardware que ya tienes: no hace falta ningún dispositivo cuántico para usarla. También se la llama criptografía postcuántica (PQC), cifrado post-cuántico o poscuántico, y criptografía resistente a la computación cuántica.

Sustituye la parte del cifrado actual que una computadora cuántica rompería: los algoritmos de clave pública con los que se acuerdan claves y se firma, como RSA, Diffie-Hellman y las curvas elípticas. Los cifrados simétricos que protegen los datos en sí, como AES-256, se mantienen.

## Por qué importa ya {#why}

Ninguna computadora cuántica puede romper todavía el cifrado actual. Aun así hay tres razones para actuar antes de que alguna pueda:

- **Capturar ahora, descifrar después.** El tráfico y los archivos cifrados se pueden grabar hoy y descifrar cuando exista una computadora cuántica. Los datos que deben seguir siendo secretos durante diez o veinte años quedan expuestos desde el momento en que se envían o se guardan.
- **Las migraciones llevan años.** Encontrar todos los puntos en los que un sistema usa criptografía de clave pública y sustituirla es un trabajo lento. Esperar a que la amenaza sea visible no deja tiempo.
- **Los estándares ya son definitivos, y el calendario también.** El NIST publicó los tres primeros estándares postcuánticos en agosto de 2024. Su plan de transición (IR 8547, definitivo desde octubre de 2026) deja en desuso después de 2030 los algoritmos de clave pública vulnerables, entre ellos RSA y las curvas elípticas, y los prohíbe en los estándares del NIST después de 2035. Las agencias federales de Estados Unidos deben pasar sus sistemas más sensibles al acuerdo de claves postcuántico antes de que termine 2030.

![Capturar ahora, descifrar después: qué pasa con el tráfico grabado con un acuerdo de clave clásico y con uno híbrido.](figure:harvest-timeline)

## ¿Qué algoritmos son postcuánticos? {#algorithms}

| Estándar | Algoritmo | Antes conocido como | Para qué sirve | Se basa en |
| --- | --- | --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM | CRYSTALS-Kyber | Acordar una clave de cifrado | Retículos |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA | CRYSTALS-Dilithium | Firmas digitales | Retículos |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA | SPHINCS+ | Firmas digitales | Funciones hash |

El NIST ha seleccionado dos algoritmos más cuyos estándares aún se están redactando: Falcon, para firmas, y HQC, elegido en 2025 como segunda forma de acordar claves que no depende de los retículos. ML-KEM es el que se usa hoy de forma general, y el NIST recomienda ML-KEM-768 como su conjunto de parámetros por defecto.

## Qué rompe una computadora cuántica {#breaks}

| Algoritmo | Para qué se usa | Frente a una computadora cuántica |
| --- | --- | --- |
| RSA, Diffie-Hellman | Intercambio de claves, firmas | Los rompe el algoritmo de Shor |
| Curvas elípticas (ECDH, ECDSA, X25519, Ed25519) | Intercambio de claves, firmas | Las rompe el algoritmo de Shor |
| AES-256 | Cifrar los datos | Resiste. El algoritmo de Grover deja unos 128 bits de seguridad |
| SHA-256, SHA-3 | Funciones hash | Resisten |
| ML-KEM, ML-DSA, SLH-DSA | Acuerdo de claves, firmas | No se conoce ningún ataque cuántico |

Los detalles están en [Computación cuántica y encriptación]({{page:quantum-computing}}).

## Por qué se despliega en modo híbrido {#hybrid}

El cifrado híbrido ejecuta a la vez un intercambio de claves clásico y uno postcuántico, y deriva la clave de cifrado de los dos. Los datos siguen siendo confidenciales mientras uno de los dos no se rompa. Así se cubren dos riesgos a la vez: una futura computadora cuántica, que rompe la mitad clásica, y un fallo que se descubra en los algoritmos postcuánticos, más recientes y con menos años de análisis.

Así es como se está implantando la encriptación postcuántica en la práctica. TLS 1.3 en los principales navegadores combina X25519 con ML-KEM-768, y Signal ([PQXDH](https://signal.org/docs/specifications/pqxdh/)) e iMessage ([PQ3](https://security.apple.com/blog/imessage-pq3/)) combinan del mismo modo un intercambio de curva elíptica con uno postcuántico. El plan de transición del NIST admite las técnicas híbridas, y señala que añaden complejidad y que se espera que sean un paso temporal hacia el uso de algoritmos postcuánticos solos.

## Cómo usar encriptación postcuántica en Node.js {#node}

[pqc-vault]({{page:index}}) es una librería de código abierto para Node.js, el navegador, Python, Java y Rust que hace cifrado postcuántico híbrido en una sola llamada: X25519 y ML-KEM-768 para la clave, AES-256-GCM para los datos.

```bash
npm install pqc-vault
```

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();

const cifrado = await seal(Buffer.from("historia clínica 4711"), publicKey);
const recuperado = await open(cifrado, secretKey);

console.log(recuperado.toString()); // historia clínica 4711
```

La criptografía de debajo viene de libcrux, una implementación formalmente verificada de ML-KEM y ML-DSA. En Rust las mismas funciones están en el crate `pqc-vault` (`cargo add pqc-vault`). La instalación, la API completa y las firmas están en la [documentación de pqc-vault]({{page:index}}).

## Preguntas frecuentes {#faq}

### ¿Es lo mismo la encriptación postcuántica que la encriptación cuántica?

No. La encriptación postcuántica es software normal que resiste los ataques de las computadoras cuánticas. La encriptación cuántica suele referirse a la distribución cuántica de claves, que usa física cuántica y hardware óptico dedicado para compartir claves. Para aplicaciones, bases de datos y API, la que se aplica es la postcuántica.

### ¿Necesito una computadora cuántica para usar encriptación postcuántica?

No. Los algoritmos postcuánticos se ejecutan en procesadores normales, desde servidores hasta teléfonos. "Postcuántico" describe al atacante que están diseñados para resistir, no la máquina en la que se ejecutan.

### ¿Es AES-256 postcuántico?

AES-256 se considera seguro frente a las computadoras cuánticas. El algoritmo de Grover acelera la búsqueda de la clave, pero contra una clave de 256 bits sigue dejando unos 128 bits de seguridad. Lo que una computadora cuántica rompe es el intercambio de clave pública con el que se entrega la clave AES, y esa es la parte que sustituye la encriptación postcuántica.

### ¿Es ML-KEM lo mismo que Kyber?

ML-KEM es la forma estandarizada de CRYSTALS-Kyber, publicada por el NIST como FIPS 203 en agosto de 2024. Tiene pequeños cambios respecto a la última versión de Kyber, así que no son interoperables. Los sistemas nuevos deben usar ML-KEM.

### ¿Es más lenta la encriptación postcuántica?

En tiempo de cálculo, ML-KEM es más o menos igual de rápido que las curvas elípticas. El coste está en el tamaño: una clave pública ML-KEM-768 ocupa 1184 bytes y su texto cifrado 1088 bytes, mientras que X25519 necesita 32 bytes para cada uno. Para datos en reposo y para la mayoría de los protocolos es una sobrecarga pequeña.

### ¿Cuándo romperán RSA las computadoras cuánticas?

Nadie lo sabe. Ninguna máquina construida hasta ahora puede hacerlo, y hace falta una computadora cuántica grande y con corrección de errores. Por el ataque de capturar ahora y descifrar después, los datos de larga vida están en riesgo antes de ese día, y por eso los organismos de estandarización recomiendan migrar ya.

## Fuentes {#sources}

- NIST, [proyecto de criptografía postcuántica](https://csrc.nist.gov/projects/post-quantum-cryptography) (en inglés)
- NIST, [FIPS 203: estándar del mecanismo de encapsulación de claves basado en retículos](https://csrc.nist.gov/pubs/fips/203/final) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- CISA, NSA y NIST, [preparación cuántica: migración a la criptografía postcuántica](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography) (en inglés)
- IETF, [acuerdo de claves híbrido postcuántico ECDHE-MLKEM para TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) (en inglés)
