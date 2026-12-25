---
key: hybrid-encryption
slug: cifrado-hibrido-postcuantico
headline: Cifrado híbrido postcuántico: por qué se usan juntos X25519 y ML-KEM
title: Cifrado híbrido postcuántico: X25519 y ML-KEM juntos
description: El cifrado híbrido postcuántico combina un intercambio de claves clásico con ML-KEM: los datos siguen a salvo si uno de los dos resiste. Cómo funciona.
tagline: Un intercambio de claves clásico y uno postcuántico, combinados para que un atacante tenga que romper los dos.
about: Hybrid cryptosystem | https://en.wikipedia.org/wiki/Hybrid_cryptosystem
---

## ¿Qué es el cifrado híbrido postcuántico? {#what}

El cifrado híbrido postcuántico ejecuta dos intercambios de claves para el mismo mensaje, uno clásico (normalmente X25519) y uno postcuántico (normalmente ML-KEM-768), y deriva la clave de cifrado de los dos resultados. Los datos siguen siendo confidenciales mientras al menos uno de los dos no se rompa.

Cubre dos riesgos a la vez. Si una futura computadora cuántica rompe la mitad clásica, la mitad postcuántica sigue protegiendo los datos. Si se descubre un fallo en el algoritmo postcuántico, más reciente, o en una implementación suya, la mitad clásica sigue protegiendo los datos.

## Dos significados de "híbrido" {#meanings}

La palabra se usa para dos cosas distintas, y un sistema puede ser las dos:

- **Clave pública más simétrico.** Un algoritmo de clave pública entrega una clave, y un cifrado simétrico como AES cifra los datos con ella. Casi todo el cifrado funciona así.
- **Clásico más postcuántico.** Dos algoritmos de clave pública, uno de cada tipo, entregan la clave juntos. Esto es lo que significa "híbrido" en criptografía postcuántica, y de lo que trata esta página.

## Cómo funciona la combinación {#how}

Para cada mensaje, el remitente hace cuatro cosas:

- **Intercambio clásico.** Genera un par de claves X25519 efímero y calcula un secreto compartido con la clave pública X25519 del destinatario.
- **Encapsulación postcuántica.** Ejecuta ML-KEM contra la clave pública ML-KEM del destinatario, lo que da un texto cifrado y un segundo secreto compartido.
- **Derivación de la clave.** Introduce los dos secretos compartidos en una función de derivación de claves como HKDF.
- **Cifrado.** Cifra los datos con la clave derivada y un cifrado autenticado como AES-256-GCM.

Importa cómo se combinan los dos secretos. Los combinadores cuidadosos, como X-Wing, mezclan también valores públicos del intercambio en la derivación, lo que liga la clave a ese intercambio y a ese destinatario.

![Cómo combina pqc-vault X25519 y ML-KEM-768 en una sola clave de AES-256-GCM.](figure:hybrid-key)

## Dónde se usa {#where}

| Dónde | Combinación | Estado |
| --- | --- | --- |
| TLS 1.3 | X25519 + ML-KEM-768 (X25519MLKEM768) | Lo admiten los principales navegadores |
| OpenSSH | X25519 + ML-KEM-768 (mlkem768x25519-sha256) | Intercambio de claves por defecto desde OpenSSH 10.0 (abril de 2025) |
| Signal | Curva elíptica + KEM postcuántico (PQXDH) | Desplegado desde 2023 |
| iMessage | Curva elíptica + KEM postcuántico (PQ3) | Desplegado desde 2024 |

## Qué cuesta {#cost}

Sobre todo bytes. X25519 añade 32 bytes a un mensaje y ML-KEM-768 añade un texto cifrado de 1088 bytes. La clave pública también crece, hasta algo más de 1,2 kB. El tiempo de cálculo es pequeño: las dos operaciones tardan mucho menos de un milisegundo en los procesadores actuales.

Para los datos guardados y para la mayoría de los protocolos este coste es insignificante. Pesa más donde se intercambian muchos mensajes pequeños, o donde un saludo inicial deja de caber en un solo paquete de red.

![Los bytes de un mensaje sellado por pqc-vault. La sobrecarga fija es de 1155 bytes.](figure:sealed-message)

## Qué dicen los organismos de estandarización {#positions}

El plan de transición del NIST admite las técnicas híbridas, y señala que añaden complejidad y que se espera que sean un paso temporal antes de usar algoritmos postcuánticos solos. El NCSC del Reino Unido también recomienda tratar un esquema híbrido como una medida provisional. Los dos ven el modo híbrido como una forma razonable de empezar, no como el estado final.

## Cifrado híbrido en Node.js {#use}

[pqc-vault]({{page:index}}) hace esta construcción en una sola llamada, con X25519, ML-KEM-768, HKDF-SHA256 y AES-256-GCM, y liga la clave a la clave pública del destinatario. Los datos asociados atan un mensaje sellado a su sitio, de modo que no se puede mover a otro registro.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const { publicKey, secretKey } = await generateKeypair();
const aad = Buffer.from("clientes/842/iban");

const sellado = await seal(Buffer.from("ES9121000418450200051332"), publicKey, { aad });
console.log((await open(sellado, secretKey, { aad })).toString()); // ES9121000418450200051332
```

## Preguntas frecuentes {#faq}

### ¿El cifrado híbrido es más débil que el postcuántico solo?

No. Con un combinador bien hecho, un híbrido es al menos tan fuerte como la más fuerte de sus dos partes. El coste son bytes de más y una implementación más compleja, no menos seguridad.

### ¿Por qué no usar ML-KEM solo?

ML-KEM lleva menos años de análisis y de experiencia de implementación que las curvas elípticas. Combinarlo con X25519 significa que una sorpresa en cualquiera de los dos no expone los datos. Varias agencias nacionales recomiendan o exigen el enfoque híbrido durante la transición.

### ¿Hará falta el modo híbrido para siempre?

Probablemente no. El NIST espera que las soluciones híbridas sean temporales y lleven más adelante al uso de algoritmos postcuánticos solos, cuando haya crecido la confianza en ellos.

### ¿El cifrado híbrido protege frente a capturar ahora, descifrar después?

Sí. El tráfico grabado solo se podrá descifrar más adelante si se rompen las dos mitades, y no se conoce ningún ataque cuántico contra la mitad ML-KEM. Más detalles en [Capturar ahora, descifrar después]({{page:harvest-now-decrypt-later}}).

### ¿Qué es X25519MLKEM768?

Es el nombre del intercambio de claves híbrido que se usa en TLS 1.3: un intercambio X25519 y una encapsulación ML-KEM-768 se ejecutan en paralelo, y los dos resultados alimentan la derivación de claves de TLS.

## Fuentes {#sources}

- IETF, [acuerdo de claves híbrido postcuántico ECDHE-MLKEM para TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) (en inglés)
- IETF, [X-Wing: KEM híbrido postcuántico de uso general](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (en inglés)
- OpenSSH, [criptografía postcuántica](https://www.openssh.com/pq.html) (en inglés)
- Signal, [el protocolo de acuerdo de claves PQXDH](https://signal.org/docs/specifications/pqxdh/) (en inglés)
- Apple, [iMessage con PQ3](https://security.apple.com/blog/imessage-pq3/) (en inglés)
- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- NCSC (Reino Unido), [próximos pasos en la preparación para la criptografía postcuántica](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography) (en inglés)
