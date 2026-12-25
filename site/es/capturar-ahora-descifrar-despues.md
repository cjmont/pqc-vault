---
key: harvest-now-decrypt-later
slug: capturar-ahora-descifrar-despues
headline: Capturar ahora, descifrar después: la amenaza cuántica para los datos que envías hoy
title: Capturar ahora, descifrar después: qué es y cómo defenderse
description: Capturar ahora, descifrar después (harvest now, decrypt later): grabar hoy datos cifrados para descifrarlos con una computadora cuántica. Riesgos y defensa.
tagline: Por qué los datos cifrados que se graban hoy podrán leerse dentro de unos años, para qué datos importa y qué lo impide.
about: Harvest now, decrypt later | https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later
---

## ¿Qué es capturar ahora, descifrar después? {#what}

Capturar ahora, descifrar después (en inglés, harvest now, decrypt later) es un ataque en dos pasos separados por años. Hoy, un atacante graba tráfico cifrado o copia archivos cifrados que no puede leer. Más adelante, cuando una computadora cuántica pueda romper el intercambio de claves que los protegía, descifra lo que guardó. También se le llama almacenar ahora, descifrar después, y descifrado retrospectivo.

El ataque no necesita hoy ninguna computadora cuántica, solo almacenamiento. Por eso es la razón principal para adoptar el cifrado postcuántico antes de que las computadoras cuánticas puedan romper algo.

## Cómo funciona el ataque {#how}

- **Grabar.** El atacante captura una conexión, incluido el saludo inicial en el que las dos partes acuerdan una clave con RSA o con una curva elíptica.
- **Guardar.** La grabación se almacena. El almacenamiento es barato, y al atacante le basta con guardar lo que parece valioso.
- **Romper el intercambio de claves.** Con una computadora cuántica grande, el algoritmo de Shor recupera la clave de sesión a partir del saludo grabado.
- **Descifrar.** Con la clave de sesión se descifran los datos grabados, aunque el cifrado simétrico, como AES-256, nunca se haya roto.

Después no hay nada que hacer. Los datos enviados con un intercambio de claves clásico quedan expuestos mientras alguien conserve una copia.

![El mismo tráfico grabado con un acuerdo de clave clásico y con uno híbrido, antes y después de que exista una gran computadora cuántica.](figure:harvest-timeline)

## Qué datos corren riesgo {#data}

El riesgo depende de cuánto tiempo deben seguir siendo secretos los datos:

| Datos | Cuánto tiempo deben ser secretos | Riesgo |
| --- | --- | --- |
| Tokens de sesión, códigos de un solo uso | De minutos a días | Bajo |
| Números de tarjetas de pago | Unos pocos años | Moderado |
| Documentos personales y de identidad | Décadas | Alto |
| Historiales médicos y datos genéticos | Toda la vida | Alto |
| Secretos comerciales, código fuente, diseños | De años a décadas | Alto |
| Expedientes gubernamentales y legales | Décadas | Alto |

## La regla de Mosca {#mosca}

Michele Mosca resumió la cuestión en una desigualdad. Sea X el número de años que los datos deben seguir siendo secretos, Y el número de años que se tarda en migrar tus sistemas, y Z el número de años que faltan para que una computadora cuántica pueda romper la criptografía de clave pública actual. Si X más Y es mayor que Z, los datos ya están en riesgo.

Nadie conoce Z. Tú sí conoces X e Y, y para los datos de vida larga su suma suele superar los diez años.

![La desigualdad de Mosca: los datos quedan expuestos cuando su tiempo de secreto más el de la migración supera el tiempo hasta una computadora cuántica.](figure:mosca)

## A qué no afecta {#limits}

- **Firmas y autenticación.** Una firma no se puede falsificar hacia atrás en el tiempo, así que un inicio de sesión o una firma comprobados hoy no se deshacen después. Las claves de firma en las que hay que confiar durante muchos años son un asunto aparte.
- **Cifrado simétrico con claves que nunca viajaron.** Los datos cifrados con AES-256 bajo una clave que nunca se envió ni se envolvió con un algoritmo de clave pública no quedan expuestos por este ataque.

El segundo punto tiene trampa. La mayoría de los datos guardados se cifran con una clave que, a su vez, está envuelta con RSA o con una curva elíptica. Si la clave envuelta se copia junto con los datos, el ataque se aplica.

## Cómo defenderse {#defend}

- **Usa ya el intercambio de claves postcuántico.** En las conexiones, activa el intercambio híbrido de X25519 y ML-KEM-768 en TLS 1.3 y en SSH. Protege todo lo que se envíe a partir de ese día.
- **Protege igual los datos guardados.** Cifra los registros de vida larga hacia una clave pública postcuántica o híbrida, y vuelve a envolver las claves de los datos existentes.
- **Empieza por los datos de vida más larga.** Ordena el trabajo según cuánto tiempo debe seguir siendo secreto cada tipo de dato.
- **Guarda menos.** Los datos que no se guardan ni se envían no se pueden capturar.

## Sellar un registro de vida larga {#use}

[pqc-vault]({{page:index}}) cifra hacia una clave pública híbrida, X25519 más ML-KEM-768, así que una copia hecha hoy no se puede abrir rompiendo solo la curva elíptica.

```js
import { generateKeypair, seal, open } from "pqc-vault";

// La bóveda guarda la clave secreta. Los servidores de aplicación solo tienen la clave pública.
const { publicKey, secretKey } = await generateKeypair();

const registro = Buffer.from(JSON.stringify({ paciente: "p_1907", diagnostico: "J45.909" }));
const sellado = await seal(registro, publicKey, { aad: Buffer.from("pacientes/p_1907") });

const abierto = await open(sellado, secretKey, { aad: Buffer.from("pacientes/p_1907") });
console.log(JSON.parse(abierto.toString()).paciente); // p_1907
```

## Preguntas frecuentes {#faq}

### ¿Está ocurriendo hoy el ataque de capturar ahora, descifrar después?

No se puede observar directamente, porque grabar tráfico no deja rastro. Las agencias de seguridad lo tratan como una amenaza actual: el NIST, la CISA y la NSA lo citan como motivo para migrar ya, y OpenSSH avisa de él cuando una conexión no usa un intercambio de claves postcuántico.

### ¿AES-256 protege frente a capturar ahora, descifrar después?

Solo si la clave no se entregó con un algoritmo vulnerable a la computación cuántica. AES-256 resiste, pero el ataque va contra el intercambio de claves o contra el envoltorio de la clave, y de ahí obtiene la clave AES.

### ¿Los datos que envié el año pasado ya están expuestos?

Si se grabaron y viajaron con un intercambio de claves clásico, se podrán descifrar cuando exista una computadora cuántica. Eso no se puede cambiar. Lo que sí se puede cambiar es cómo se protegen los datos a partir de ahora.

### ¿TLS 1.3 protege frente a este ataque?

Solo con un intercambio de claves postcuántico o híbrido. TLS 1.3 con X25519 solo da secreto hacia adelante frente a los atacantes de hoy, pero una computadora cuántica puede romper un saludo grabado. Con X25519MLKEM768 eso ya no le basta al atacante.

### ¿Cuándo debo actuar?

Ya, para los datos que deben seguir siendo secretos durante muchos años. La defensa solo protege los datos enviados o guardados después de implantarla.

## Fuentes {#sources}

- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- CISA, NSA y NIST, [preparación cuántica: migración a la criptografía postcuántica](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography) (en inglés)
- OpenSSH, [criptografía postcuántica](https://www.openssh.com/pq.html) (en inglés)
- Michele Mosca, [la ciberseguridad en una era con computadoras cuánticas: ¿estaremos preparados?](https://eprint.iacr.org/2015/1075) (en inglés)
