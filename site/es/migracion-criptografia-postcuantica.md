---
key: migration
slug: migracion-criptografia-postcuantica
headline: Migración a la criptografía postcuántica: plazos y lista de pasos
title: Migración a la criptografía postcuántica: plazos y pasos
description: Cómo migrar a la criptografía postcuántica: los plazos del NIST, del NCSC británico y de la Unión Europea, qué cambiar primero y una lista de pasos.
tagline: Las fechas que se aplican, qué cambiar primero y los pasos que un equipo de software puede empezar este trimestre.
about: Post-quantum cryptography | https://en.wikipedia.org/wiki/Post-quantum_cryptography
---

## Por qué migrar ya {#why}

Migrar a la criptografía postcuántica significa sustituir RSA, Diffie-Hellman y las curvas elípticas por algoritmos que una computadora cuántica no sabe romper. Esa computadora todavía no existe, pero hay dos cosas que hacen que el trabajo sea actual. Los datos cifrados que se graban hoy se podrán descifrar más adelante, y encontrar y sustituir cada uso de criptografía de clave pública en un sistema lleva años.

## Los plazos {#deadlines}

| Quién | Fecha | Qué |
| --- | --- | --- |
| NIST, Estados Unidos | Después de 2030 | Los algoritmos de clave pública vulnerables quedan en desuso |
| NIST, Estados Unidos | Después de 2035 | Quedan prohibidos en los estándares del NIST |
| Agencias federales de Estados Unidos | 31 de diciembre de 2030 | Acuerdo de claves postcuántico en los sistemas de alto valor y alto impacto |
| Agencias federales de Estados Unidos | 31 de diciembre de 2031 | Firmas postcuánticas en esos sistemas |
| NCSC, Reino Unido | 2028 | Inventario hecho y plan de migración definido |
| NCSC, Reino Unido | 2031 | Migraciones de máxima prioridad realizadas |
| NCSC, Reino Unido | 2035 | Migración completa |
| Hoja de ruta de la Unión Europea | Final de 2026 | Todos los Estados miembros han empezado la transición |
| Hoja de ruta de la Unión Europea | Final de 2030 | Los casos de uso de alto riesgo están protegidos |

Estas fechas obligan primero a los gobiernos y a sus proveedores. Las demás organizaciones las heredan a través de contratos, auditorías y normas sectoriales, y son una buena referencia para cualquier plan.

![Plazos de migración postcuántica del NIST, el NCSC del Reino Unido y la Unión Europea, de 2024 a 2035.](figure:migration-deadlines)

## Qué migrar primero {#order}

| Prioridad | Qué | Por qué |
| --- | --- | --- |
| 1 | El intercambio de claves de los datos que deben ser secretos durante años | Se puede grabar hoy y descifrar más adelante |
| 2 | Los datos guardados cuyas claves están envueltas con RSA o curvas elípticas | Una copia de los datos y de la clave envuelta basta para un ataque posterior |
| 3 | Las claves de firma de vida larga: raíces, firmware, firma de código | Deben seguir siendo de confianza cuando existan computadoras cuánticas |
| 4 | Todo lo demás: firmas de vida corta, autenticación interna | Solo corre riesgo cuando exista una computadora cuántica |

## Lista de pasos {#steps}

- **Haz un inventario.** Anota dónde se usa criptografía de clave pública: TLS, SSH, VPN, gestión de claves, datos guardados, tokens, certificados, firma de código, servicios de terceros.
- **Clasifica los datos.** Para cada tipo de dato, apunta cuántos años debe seguir siendo secreto.
- **Activa el intercambio de claves híbrido.** Habilita X25519 con ML-KEM-768 en TLS 1.3 y en SSH allí donde tu software lo admita. A menudo es un cambio de configuración o una actualización.
- **Protege los datos guardados.** Cifra los registros de vida larga hacia una clave pública postcuántica o híbrida, y vuelve a envolver las claves de datos existentes.
- **Planifica las firmas.** Empieza por las claves que no se pueden sustituir fácilmente una vez desplegadas.
- **Diseña para poder cambiar.** Registra qué algoritmo protegió cada dato, para que el próximo cambio sea una migración y no una reescritura.
- **Mide.** Las claves, los textos cifrados y las firmas son más grandes. Revisa las columnas de la base de datos, los límites de tamaño de los mensajes y el tamaño de los saludos iniciales.
- **Pregunta a tus proveedores.** Los proveedores de nube, los procesadores de pagos y los fabricantes de módulos de seguridad de hardware tienen sus propios calendarios, y el tuyo depende de los suyos.

## Errores habituales {#mistakes}

- **Esperar a que se anuncie una computadora cuántica.** Para entonces, los datos grabados ya se pueden leer.
- **Escribir los algoritmos por tu cuenta.** Usa implementaciones revisadas y probadas. Los errores sutiles en este código filtran claves.
- **Sustituir AES.** AES-256 resiste. El trabajo está en las partes de clave pública.
- **Quitar de golpe el algoritmo clásico.** Un híbrido te mantiene a salvo si se descubre un fallo en el algoritmo más reciente.
- **Olvidar los datos antiguos.** Las copias de seguridad y los archivos cifrados hace años conservan su protección original hasta que alguien los vuelve a cifrar.

## Empezar por los datos guardados en Node.js {#use}

[pqc-vault]({{page:index}}) cubre el paso de los datos guardados en Node.js, Python, Java y Rust: los registros se sellan hacia una clave pública híbrida, X25519 más ML-KEM-768. Poner un identificador de clave en los datos asociados facilita la rotación de claves posterior.

```js
import { generateKeypair, seal, open } from "pqc-vault";

const claves = { "2026-12": await generateKeypair() };
const actual = "2026-12";

// Sellar: recuerda qué clave se usó y lígala al mensaje.
const fila = {
  idClave: actual,
  sellado: await seal(Buffer.from("IBAN ES9121000418450200051332"), claves[actual].publicKey, {
    aad: Buffer.from(`clientes/842/iban/${actual}`),
  }),
};

// Abrir: elige la clave por su identificador.
const abierto = await open(fila.sellado, claves[fila.idClave].secretKey, {
  aad: Buffer.from(`clientes/842/iban/${fila.idClave}`),
});
console.log(abierto.toString()); // IBAN ES9121000418450200051332
```

## Preguntas frecuentes {#faq}

### ¿Cuándo tengo que migrar a la criptografía postcuántica?

Para los sistemas federales de alto valor de Estados Unidos, antes de que termine 2030 para el acuerdo de claves y antes de que termine 2031 para las firmas. El NIST prohíbe los algoritmos antiguos después de 2035, el Reino Unido se propone terminar en 2035, y la Unión Europea pide que los casos de uso de alto riesgo estén protegidos al final de 2030.

### ¿Qué es un inventario criptográfico?

Es una lista de todos los puntos en los que un sistema usa criptografía, con el algoritmo, el tamaño de clave, la librería y los datos que protege. Es el primer paso de cualquier plan de migración, porque no se puede sustituir nada hasta encontrarlo.

### ¿Qué es la criptoagilidad?

La criptoagilidad es la capacidad de cambiar un algoritmo criptográfico sin rediseñar el sistema. En la práctica significa formatos con versión, identificadores de algoritmo guardados junto a los datos y la criptografía detrás de una sola interfaz.

### ¿Las empresas pequeñas tienen que migrar?

Sí, si guardan datos que deben seguir siendo secretos durante años, o si venden a clientes sujetos a estos plazos. La mayor parte del trabajo es actualizar el software y activar lo que ya admite.

### ¿Cuánto tarda una migración?

Años en una organización grande, sobre todo por el inventario, los proveedores y los sistemas heredados. Una sola aplicación que guarda datos sensibles puede proteger los datos nuevos en días, y por ahí conviene empezar.

## Fuentes {#sources}

- NIST, [IR 8547: transición a los estándares de criptografía postcuántica](https://csrc.nist.gov/pubs/ir/8547/final) (en inglés)
- NCSC (Reino Unido), [plazos para la migración a la criptografía postcuántica](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) (en inglés)
- Comisión Europea, [criptografía postcuántica](https://digital-strategy.ec.europa.eu/es/policies/post-quantum-cryptography)
- Comisión Europea, [hoja de ruta de aplicación coordinada para la transición a la criptografía postcuántica](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) (en inglés)
- CISA, NSA y NIST, [preparación cuántica: migración a la criptografía postcuántica](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography) (en inglés)
