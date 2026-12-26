---
key: quantum-computing
slug: computacion-cuantica-y-encriptacion
headline: Computación cuántica y encriptación: qué puede romper una computadora cuántica y qué no
title: Computación cuántica y encriptación: qué rompe y qué no
description: El algoritmo de Shor rompe RSA y las curvas elípticas, el de Grover solo debilita las claves simétricas y AES-256 resiste. Qué hacer hoy con tu cifrado.
tagline: Qué cifrado rompe una computadora cuántica (u ordenador cuántico), cuál no, a qué distancia está eso y qué cambiar hoy.
about: Quantum computing | https://en.wikipedia.org/wiki/Quantum_computing
---

## ¿Qué es la computación cuántica? {#what}

La computación cuántica es computación con cúbits en lugar de bits. Un cúbit puede estar en una combinación de 0 y 1 a la vez, y varios cúbits pueden enlazarse de modo que se comporten como un solo sistema. Para un número pequeño de problemas, esto permite algoritmos que necesitan muchos menos pasos que cualquier algoritmo conocido para una computadora normal.

Una computadora cuántica no es una computadora más rápida en general. Para la mayoría de las tareas no ofrece ninguna ventaja. Uno de los pocos problemas en los que sí la ofrece es justo aquel del que depende casi toda la criptografía de clave pública actual.

## Por qué la computación cuántica amenaza la encriptación {#threat}

Dos algoritmos cuánticos importan para la criptografía:

- **El algoritmo de Shor** (1994) encuentra los factores primos de un número y resuelve logaritmos discretos de forma eficiente. La seguridad de RSA, Diffie-Hellman y las curvas elípticas se apoya en que esos dos problemas son difíciles, así que una computadora cuántica lo bastante grande rompe los tres.
- **El algoritmo de Grover** (1996) acelera la búsqueda entre todas las claves posibles, pero solo de forma cuadrática. Reduce a la mitad la fortaleza efectiva de una clave simétrica: una clave de 256 bits conserva unos 128 bits de seguridad, que siguen estando fuera de alcance.

El resultado es desigual. Los algoritmos que acuerdan claves y firman quedan rotos del todo. Los algoritmos que cifran los datos y calculan hashes solo se debilitan, y las claves largas lo compensan.

## Qué rompe una computadora cuántica {#breaks}

| Algoritmo | Para qué se usa | Frente a una computadora cuántica |
| --- | --- | --- |
| RSA | Intercambio de claves, firmas, certificados | Lo rompe el algoritmo de Shor |
| Diffie-Hellman | Intercambio de claves | Lo rompe el algoritmo de Shor |
| Curvas elípticas (ECDH, ECDSA, X25519, Ed25519) | Intercambio de claves, firmas | Las rompe el algoritmo de Shor |
| AES-128 | Cifrar datos | Lo debilita el algoritmo de Grover |
| AES-256 | Cifrar datos | Resiste, con unos 128 bits de seguridad |
| SHA-256, SHA-3 | Funciones hash | Resisten |
| ML-KEM, ML-DSA, SLH-DSA | Acuerdo de claves, firmas | No se conoce ningún ataque cuántico |

## ¿Qué tan cerca están las computadoras cuánticas de romper la encriptación? {#when}

Ninguna computadora cuántica construida hasta ahora puede romper RSA-2048 ni las curvas elípticas en uso. Para eso hace falta una máquina grande y con corrección de errores, a la que se suele llamar computadora cuántica criptográficamente relevante. Las estimaciones publicadas de su tamaño han ido bajando con los años; una estimación de 2025 sitúa la factorización de una clave RSA de 2048 bits en menos de un millón de cúbits con ruido. Ninguna máquina existente se acerca a eso en tamaño y tasa de error.

![Dos estimaciones publicadas de los cúbits necesarios para factorizar RSA-2048 con el algoritmo de Shor.](figure:shor-estimates)

Nadie puede dar una fecha fiable. Los organismos de estandarización planifican como si pudiera ocurrir dentro de la vida útil de los datos actuales: el plan de transición del NIST deja en desuso después de 2030 los algoritmos de clave pública vulnerables y los prohíbe en sus estándares después de 2035.

## Capturar ahora, descifrar después {#hndl}

Capturar ahora, descifrar después (harvest now, decrypt later) es el ataque que hace que la fecha importe menos. Alguien graba hoy tráfico cifrado o copia archivos cifrados, los guarda, y los descifra cuando una computadora cuántica pueda romper el intercambio de claves que los protegía. Nada de lo ya grabado se puede arreglar después.

Los datos en riesgo son los que deben seguir siendo secretos durante mucho tiempo: datos personales y médicos, registros financieros, documentos de identidad, secretos comerciales, archivos de gobierno. Para esos datos, el momento de cambiar el intercambio de claves es antes de enviarlos o guardarlos, es decir, ahora.

## Qué hacer hoy {#today}

- **Mantén AES-256** para los datos en sí. No hace falta sustituirlo.
- **Cambia primero el intercambio de claves.** Sustituye o combina el intercambio de claves con RSA y curvas elípticas por ML-KEM, el estándar postcuántico (FIPS 203). Eso es lo que detiene el ataque de capturar ahora y descifrar después.
- **Usa el modo híbrido.** Combinar un intercambio clásico con ML-KEM mantiene los datos seguros si cualquiera de los dos resiste.
- **Planifica las firmas.** Una firma no se puede falsificar hacia atrás en el tiempo, así que es menos urgente que el cifrado, pero las claves y los certificados que deben ser de confianza durante muchos años deberían pasar a ML-DSA (FIPS 204).
- **Usa una implementación revisada.** No escribas estos algoritmos por tu cuenta.

En Node.js, Python, Java y Rust, [pqc-vault]({{page:index}}) hace la construcción híbrida en una sola llamada, para cifrar y para firmar:

```js
import { generateSigningKeypair, sign, verify } from "pqc-vault";

const { publicKey, secretKey } = await generateSigningKeypair();

const contrato = Buffer.from("contrato 2026-0042, vigente hasta 2046");
const firma = await sign(contrato, secretKey); // Ed25519 + ML-DSA-65

console.log(await verify(contrato, firma, publicKey)); // true
```

Más sobre los algoritmos y sobre cómo cifrar datos en [Encriptación postcuántica]({{page:post-quantum-encryption}}).

## Preguntas frecuentes {#faq}

### ¿Puede una computadora cuántica romper AES-256?

No se conoce ningún ataque que lo consiga. El algoritmo de Grover reduce el trabajo de buscar la clave a más o menos su raíz cuadrada, lo que deja a AES-256 con unos 128 bits de seguridad. Eso se considera seguro, y por eso AES-256 sigue siendo el cifrado recomendado para los datos.

### ¿Puede una computadora cuántica romper RSA?

Sí, en principio. El algoritmo de Shor factoriza el número con el que se construye una clave RSA, y con eso se puede calcular la clave privada a partir de la pública. Ninguna computadora cuántica construida hasta ahora es lo bastante grande para hacerlo con los tamaños de clave en uso.

### ¿Qué es el algoritmo de Shor?

El algoritmo de Shor es un algoritmo cuántico, publicado por Peter Shor en 1994, que factoriza enteros y calcula logaritmos discretos en tiempo polinómico. Esos son los problemas difíciles en los que se apoyan RSA, Diffie-Hellman y la criptografía de curva elíptica, así que rompe los tres en una computadora cuántica lo bastante grande.

### ¿Qué es un cúbit?

Un cúbit (qubit) es la unidad de información de una computadora cuántica. A diferencia de un bit, que vale 0 o 1, un cúbit puede estar en una combinación de ambos hasta que se mide. Las computadoras cuánticas útiles necesitan muchos cúbits con tasas de error bajas, y esa es la principal dificultad de ingeniería.

### ¿Qué es el Q-Day?

Q-Day o Día Q es el nombre informal del día en que una computadora cuántica sea capaz de romper la criptografía de clave pública que se usa hoy. Su fecha se desconoce. Los datos grabados antes del Q-Day y protegidos solo con un intercambio de claves clásico se podrán descifrar después.

### ¿Pueden las computadoras cuánticas romper Bitcoin?

Las firmas de Bitcoin usan curvas elípticas, que el algoritmo de Shor rompe, así que una computadora cuántica lo bastante grande podría falsificarlas. Sus funciones hash solo se debilitan con el algoritmo de Grover. Ninguna máquina existente puede hacer ninguna de las dos cosas, y pasar una cadena de bloques a firmas postcuánticas es un problema de ingeniería abierto.

## Fuentes {#sources}

- Peter Shor, [algoritmos de tiempo polinómico para la factorización y los logaritmos discretos en una computadora cuántica](https://arxiv.org/abs/quant-ph/9508027) (en inglés)
- Lov Grover, [un algoritmo cuántico rápido para la búsqueda en bases de datos](https://arxiv.org/abs/quant-ph/9605043) (en inglés)
- Craig Gidney, [cómo factorizar enteros RSA de 2048 bits con menos de un millón de cúbits con ruido](https://arxiv.org/abs/2505.15917) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- CISA, NSA y NIST, [preparación cuántica: migración a la criptografía postcuántica](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography) (en inglés)
