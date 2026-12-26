---
key: shors-algorithm
slug: algoritmo-de-shor
headline: El algoritmo de Shor: cómo una computadora cuántica rompe RSA y las curvas elípticas
title: Algoritmo de Shor: cómo la computación cuántica rompe RSA
description: El algoritmo de Shor rompe RSA y las curvas elípticas en una computadora cuántica lo bastante grande. Cómo funciona, qué necesita y qué lo resiste.
tagline: El algoritmo cuántico detrás de la amenaza al cifrado actual: qué hace, qué tamaño de máquina necesita y qué no puede romper.
about: Shor's algorithm | https://en.wikipedia.org/wiki/Shor%27s_algorithm
---

## ¿Qué es el algoritmo de Shor? {#what}

El algoritmo de Shor es un algoritmo cuántico, publicado por Peter Shor en 1994, que encuentra los factores primos de un número grande y calcula logaritmos discretos en tiempo polinómico. No se conoce ningún algoritmo para una computadora normal que haga ninguna de las dos cosas de forma eficiente, y la seguridad de RSA, Diffie-Hellman y la criptografía de curva elíptica depende justo de eso.

En una computadora cuántica lo bastante grande, el algoritmo convierte una clave pública en su clave privada. Es la razón por la que existe la criptografía postcuántica.

## Cómo funciona, en términos sencillos {#how}

Factorizar un número se puede convertir en otro problema: encontrar el periodo de una función, es decir, cada cuánto se repite. El algoritmo de Shor usa una computadora cuántica solo para ese paso.

- **Reducir a la búsqueda de un periodo.** Para el número N que se quiere factorizar, se elige un número a y se considera la secuencia a, a al cuadrado, a al cubo y así sucesivamente, cada término módulo N. La secuencia se repite con cierto periodo r.
- **Encontrar el periodo con una computadora cuántica.** Un registro cuántico se pone en superposición de muchos exponentes a la vez, y una transformada cuántica de Fourier hace que el periodo aparezca al medir el registro.
- **Terminar en una computadora normal.** Conocido r, un cálculo clásico corto con máximos comunes divisores da los factores de N con alta probabilidad.

La misma idea, aplicada a puntos de una curva en lugar de a números módulo N, resuelve el problema del logaritmo discreto del que dependen las curvas elípticas.

## Qué rompe y qué no {#breaks}

| Algoritmo | Problema en el que se apoya | Frente al algoritmo de Shor |
| --- | --- | --- |
| RSA | Factorización | Roto |
| Diffie-Hellman, DSA | Logaritmo discreto | Rotos |
| ECDH, ECDSA, X25519, Ed25519 | Logaritmo discreto en curvas elípticas | Rotos |
| AES, ChaCha20 | No tienen una estructura que pueda aprovechar | No les afecta |
| SHA-2, SHA-3 | No tienen una estructura que pueda aprovechar | No les afecta |
| ML-KEM, ML-DSA | Problemas sobre retículos | No les afecta, y no se conoce ningún ataque cuántico |

A los cifrados simétricos y a las funciones hash solo les afecta el algoritmo de Grover, que es mucho más débil. Consulta [¿AES-256 es seguro frente a la computación cuántica?]({{page:aes-256-quantum}}).

## Qué tamaño de computadora cuántica necesita {#resources}

Ejecutar el algoritmo de Shor contra claves reales requiere una computadora cuántica tolerante a fallos: una con suficientes cúbits, de suficiente calidad, para corregir sus propios errores durante todo el cálculo.

- Una estimación de 2019 de Craig Gidney y Martin Ekerå situó la factorización de una clave RSA de 2048 bits en unos 20 millones de cúbits ruidosos y 8 horas.
- Una estimación de 2025 de Craig Gidney la bajó a menos de un millón de cúbits ruidosos y menos de una semana.
- Para las curvas elípticas, una estimación de 2017 calculó que una curva de 256 bits necesita unos 2330 cúbits lógicos, menos que las claves RSA de fortaleza parecida.

Ninguna máquina construida hasta ahora se acerca a esas cifras en tamaño y tasa de error. Las demostraciones en hardware real solo han factorizado números muy pequeños, como 15 y 21. Las estimaciones siguen bajando, y nadie puede dar una fecha fiable.

![Dos estimaciones publicadas de los cúbits necesarios para factorizar RSA-2048 con el algoritmo de Shor.](figure:shor-estimates)

## El algoritmo de Shor y el algoritmo de Grover {#grover}

| | Algoritmo de Shor | Algoritmo de Grover |
| --- | --- | --- |
| Qué hace | Factoriza números y resuelve logaritmos discretos | Busca entre posibilidades sin ordenar |
| Aceleración | De prácticamente imposible a factible | Cuadrática: la raíz cuadrada del trabajo |
| A qué afecta | A la criptografía de clave pública: RSA, Diffie-Hellman, curvas elípticas | A los cifrados simétricos y a las funciones hash |
| Remedio | Sustituir el algoritmo | Usar claves largas, como AES-256 |

## La defensa {#defence}

La defensa es dejar de depender de la factorización y de los logaritmos discretos. ML-KEM y ML-DSA, los estándares postcuánticos del NIST, se apoyan en problemas sobre retículos, para los que no se conoce ningún algoritmo cuántico eficiente. Como el tráfico grabado se puede descifrar más adelante, lo primero que debe cambiar es el intercambio de claves. Más detalles en [Capturar ahora, descifrar después]({{page:harvest-now-decrypt-later}}).

En Node.js, Python, Java y Rust, [pqc-vault]({{page:index}}) combina X25519 con ML-KEM-768, así que romper la curva elíptica con el algoritmo de Shor no basta para leer los datos:

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const sellado = await seal(Buffer.from("cuenta 4711, saldo 1250,00"), publicKey);

console.log((await open(sellado, secretKey)).toString()); // cuenta 4711, saldo 1250,00
```

## Preguntas frecuentes {#faq}

### ¿El algoritmo de Shor ha roto RSA?

No. Está demostrado que el algoritmo funciona, pero ninguna computadora cuántica es lo bastante grande y fiable para ejecutarlo contra una clave real. En hardware real solo se han factorizado números diminutos.

### ¿Cuántos cúbits hacen falta para romper RSA-2048?

La estimación más reciente citada aquí, de 2025, es de menos de un millón de cúbits físicos ruidosos funcionando menos de una semana. Las estimaciones anteriores rondaban los 20 millones. Son cúbits de una calidad, y con un esquema de corrección de errores, que ninguna máquina ha demostrado a esa escala.

### ¿El algoritmo de Shor rompe también las curvas elípticas?

Sí. Una variante resuelve el problema del logaritmo discreto en curvas elípticas, lo que rompe ECDH, ECDSA, X25519 y Ed25519. Las claves de curva elíptica son más cortas, así que hacen falta menos cúbits para romperlas que para claves RSA de fortaleza comparable.

### ¿Sirve de algo alargar las claves RSA?

No de forma útil. El trabajo del algoritmo de Shor crece despacio con el tamaño de la clave, mientras que el coste de usar la clave crece deprisa. Unas claves lo bastante grandes para resistir serían impracticables, y por eso la respuesta es cambiar de algoritmo.

### ¿El algoritmo de Shor rompe AES-256?

No. El algoritmo de Shor necesita la estructura matemática de la criptografía de clave pública, que AES no tiene. A AES solo le afecta el algoritmo de Grover, y AES-256 conserva unos 128 bits de seguridad frente a él.

## Fuentes {#sources}

- Peter Shor, [algoritmos de tiempo polinómico para la factorización y los logaritmos discretos en una computadora cuántica](https://arxiv.org/abs/quant-ph/9508027) (en inglés)
- Craig Gidney y Martin Ekerå, [cómo factorizar enteros RSA de 2048 bits en 8 horas con 20 millones de cúbits ruidosos](https://arxiv.org/abs/1905.09749) (en inglés)
- Craig Gidney, [cómo factorizar enteros RSA de 2048 bits con menos de un millón de cúbits ruidosos](https://arxiv.org/abs/2505.15917) (en inglés)
- Martin Roetteler y otros, [estimación de recursos cuánticos para calcular logaritmos discretos en curvas elípticas](https://arxiv.org/abs/1706.06752) (en inglés)
- NIST, [IR 8105: informe sobre criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8105/final) (en inglés)
