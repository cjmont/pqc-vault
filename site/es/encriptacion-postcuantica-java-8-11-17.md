---
key: java-older
slug: encriptacion-postcuantica-java-8-11-17
requires: maven
headline: Encriptación postcuántica en Java 8, 11, 17 y 21
title: Encriptación postcuántica en Java 8, 11, 17 y 21
description: Java 8 y 11 no tienen ML-KEM ni ML-DSA. Java 17 y 21 los recibieron en octubre de 2026. Comprueba tu Java y añade encriptación postcuántica sin cambiar de JDK.
tagline: Qué versiones de Java tienen ML-KEM y ML-DSA, cómo comprobar la que usas y cómo cifrar en cualquiera de ellas.
about: Java | https://es.wikipedia.org/wiki/Java_(lenguaje_de_programaci%C3%B3n)
---

## ¿Qué versiones de Java tienen criptografía postcuántica? {#versions}

ML-KEM (FIPS 203) y ML-DSA (FIPS 204) entraron en el JDK con el JDK 24. En octubre de 2026 se añadieron también a las dos líneas anteriores con soporte a largo plazo, en las actualizaciones 21.0.13 y 17.0.21. Java 8 y Java 11 no los tienen.

| Versión de Java | ML-KEM y ML-DSA en el JDK | Notas |
| --- | --- | --- |
| Java 8 | No | |
| Java 11 | No | |
| Java 17 | Desde la 17.0.21 | Las actualizaciones hasta la 17.0.20 no los tienen. |
| Java 21 | Desde la 21.0.13 | Las actualizaciones hasta la 21.0.12 tienen la interfaz `javax.crypto.KEM` sin ML-KEM detrás. |
| JDK 24 | Sí | No es una versión con soporte a largo plazo. |
| JDK 25 | Sí | La primera versión con soporte a largo plazo que se publicó con los dos. |

Así que la respuesta para Java 17 y 21 depende de la actualización, no de la versión mayor. Un servicio en la 21.0.12 y otro en la 21.0.13 están los dos "en Java 21", y solo el segundo tiene ML-KEM. El código que llama a `KEM.getInstance("ML-KEM")` compila en los dos y lanza `NoSuchAlgorithmException` en el primero.

Estos resultados salen de ejecutar el programa de la sección siguiente en compilaciones Eclipse Temurin de Java 8, 11, 17 (de la 17.0.18 a la 17.0.21) y 21 (de la 21.0.10 a la 21.0.13), y en Amazon Corretto 11, 17 y 21.

## Comprueba el Java que usas {#check}

Este programa compila para Java 8 y dice si el entorno de ejecución tiene los dos algoritmos. Ejecútalo en la misma imagen o en el mismo servidor que tu servicio.

```java
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class ComprobarPqc {
    static boolean tiene(String algoritmo) {
        try {
            KeyPairGenerator.getInstance(algoritmo);
            return true;
        } catch (NoSuchAlgorithmException ausente) {
            return false;
        }
    }

    public static void main(String[] args) {
        System.out.println("Java " + System.getProperty("java.version"));
        System.out.println("ML-KEM-768: " + tiene("ML-KEM-768"));
        System.out.println("ML-DSA-65: " + tiene("ML-DSA-65"));
    }
}
```

En la 21.0.12 imprime `false` dos veces, y en la 21.0.13 imprime `true` dos veces. Si tu código depende del ML-KEM del JDK, haz la misma comprobación cuando arranca la aplicación, para que una imagen base más antigua falle en el despliegue y no en la primera petición.

## Las opciones {#options}

| Opción | Qué requiere | Qué obtienes |
| --- | --- | --- |
| Actualizar Java 17 o 21 a la actualización vigente | Una imagen base o un paquete del JDK nuevos, sin cambiar de versión mayor | Las primitivas ML-KEM y ML-DSA. Sigues teniendo que construir el esquema híbrido, el cifrado y el formato. |
| Pasar de Java 8 u 11 a una versión más nueva con soporte a largo plazo | Una migración de todo el servicio | Las mismas primitivas. |
| Bouncy Castle | Una dependencia (versión 1.79 o posterior), que funciona en Java 8 | Las primitivas ML-KEM y ML-DSA como proveedor de seguridad. Sigues teniendo que construir el resto. |
| pqc-vault | Una dependencia, que funciona en Java 8 | Operaciones terminadas: cifrado híbrido (X25519 y ML-KEM-768 con AES-256-GCM) y firmas híbridas (Ed25519 y ML-DSA-65). |

Esperar tiene un coste. Los datos cifrados hoy con un intercambio de claves clásico pueden grabarse ahora y descifrarse cuando exista una computadora cuántica. [Capturar ahora, descifrar después]({{page:harvest-now-decrypt-later}}) explica por qué los datos que deben seguir siendo secretos durante años son el caso urgente.

## Paso 1: añadir la dependencia {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. El JAR está compilado para Java 8 y no tiene dependencias. La criptografía corre en una librería nativa que viene dentro del JAR para Linux (glibc y musl), macOS y Windows, en x64 y arm64, así que no depende de lo que incluya el JDK.

## Paso 2: cifrar y firmar en cualquier Java desde el 8 {#run}

Este programa usa solo lo que tiene Java 8: sin `var`, sin records y sin métodos de librería más nuevos. El mismo código fuente se compiló para Java 8 y se ejecutó en Java 8, 11, 17, 21 y 25.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;

public class EnCualquierJava {
    public static void main(String[] args) {
        System.out.println("Java " + System.getProperty("java.version"));

        // Cifrado: X25519 y ML-KEM-768, y después AES-256-GCM.
        KeyPair claves = PqcVault.generateKeypair();
        byte[] registro = "paciente 4471: alergia a la penicilina".getBytes(StandardCharsets.UTF_8);
        byte[] lugar = "pacientes/4471".getBytes(StandardCharsets.UTF_8);
        byte[] sellado = PqcVault.seal(registro, claves.publicKey(), lugar);
        byte[] abierto = PqcVault.open(sellado, claves.secretKey(), lugar);
        System.out.println(new String(abierto, StandardCharsets.UTF_8)); // paciente 4471: alergia a la penicilina

        // Firmas: Ed25519 y ML-DSA-65.
        KeyPair firmante = PqcVault.generateSigningKeypair();
        byte[] firma = PqcVault.sign(registro, firmante.secretKey());
        System.out.println(PqcVault.verify(registro, firma, firmante.publicKey())); // true
    }
}
```

## Qué cambia entre versiones {#differences}

El código es el mismo en todas las versiones. Lo que cambia es cómo se arranca la aplicación:

- **De Java 8 a 23.** Nada que configurar.
- **Java 24 y posteriores.** La JVM avisa cuando una librería carga código nativo. Arranca la aplicación con `--enable-native-access=ALL-UNNAMED`.
- **La ruta de módulos (Java 9 y posteriores).** El JAR tiene el nombre de módulo `io.github.cjmont.pqcvault`. Añade `requires io.github.cjmont.pqcvault;` a tu `module-info.java`, y en Java 24 o posterior arranca con `--enable-native-access=io.github.cjmont.pqcvault`.

Android no está soportado: el JAR lleva librerías para Linux, macOS y Windows.

## El JDK y pqc-vault juntos {#later}

Tener ML-KEM en el JDK no obliga a cambiar nada. pqc-vault funciona igual en todas las versiones, y los datos que escribió siguen siendo legibles. Su formato es propio: un mensaje sellado contiene un intercambio X25519, un texto cifrado de ML-KEM-768 y la salida de AES-256-GCM, así que la clase `KEM` del JDK por sí sola no lo lee. Los servicios escritos en Node.js, Python y Rust lo leen con la misma librería.

[Criptografía postcuántica en Java]({{page:java-guide}}) enseña a usar las clases propias del JDK.

## Preguntas frecuentes {#faq}

### ¿Java 8 soporta criptografía postcuántica?

En el JDK no. Java 8 no tiene ML-KEM ni ML-DSA. Una librería los añade: pqc-vault funciona en Java 8 y da cifrado y firmas híbridos, y Bouncy Castle 1.79 o posterior da las primitivas.

### ¿Java 11 tiene ML-KEM?

No. Java 11 no tiene ML-KEM ni ML-DSA. En Java 11 se usa una librería.

### ¿Java 17 tiene ML-KEM?

Desde la actualización 17.0.21, de octubre de 2026. Las actualizaciones anteriores de Java 17 no lo tienen.

### ¿Java 21 tiene ML-KEM?

Desde la actualización 21.0.13, de octubre de 2026. Las actualizaciones anteriores de Java 21 tienen la interfaz `javax.crypto.KEM` pero ninguna implementación de ML-KEM, así que `KEM.getInstance("ML-KEM")` falla en ellas.

### ¿Cuál es la primera versión LTS de Java con ML-KEM y ML-DSA?

El JDK 25 es la primera versión con soporte a largo plazo que se publicó con ellos. Java 21 y Java 17 los recibieron después, en las actualizaciones 21.0.13 y 17.0.21.

### ¿Tengo que actualizar el JDK para proteger datos frente a las computadoras cuánticas?

No. Puedes añadir encriptación postcuántica a un servicio en Java 8, 11, 17 o 21 con una dependencia, y actualizar el JDK a su propio ritmo.

### ¿Los datos están seguros frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 juntos, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer los datos.

## Fuentes {#sources}

- OpenJDK, [JEP 452: Key Encapsulation Mechanism API](https://openjdk.org/jeps/452)
- OpenJDK, [JEP 496: Quantum-Resistant Module-Lattice-Based Key Encapsulation Mechanism](https://openjdk.org/jeps/496)
- OpenJDK, [JEP 497: Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm](https://openjdk.org/jeps/497)
- Sistema de incidencias de OpenJDK, [JDK-8298390: Implement JEP 496](https://bugs.openjdk.org/browse/JDK-8298390) y [JDK-8298387: Implement JEP 497](https://bugs.openjdk.org/browse/JDK-8298387), con las actualizaciones que los incluyen
- OpenJDK, [JEP 472: Prepare to Restrict the Use of JNI](https://openjdk.org/jeps/472)
- Bouncy Castle, [bcprov-jdk18on en Maven Central](https://central.sonatype.com/artifact/org.bouncycastle/bcprov-jdk18on)
- [Encriptación postcuántica en Java]({{page:java-tutorial}}): el tutorial paso a paso de toda la librería
