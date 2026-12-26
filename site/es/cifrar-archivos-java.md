---
key: java-file
slug: cifrar-archivos-java
requires: maven
headline: Cómo cifrar un archivo en Java con criptografía postcuántica
title: Cifrar un archivo en Java con criptografía postcuántica
description: Cifra y descifra archivos en Java con X25519 y ML-KEM-768. Un archivo pequeño en una llamada, uno grande por partes y un archivo firmado, con código para Java 8 o superior.
tagline: De un archivo en disco a una copia cifrada que solo puede abrir quien tiene la clave secreta.
about: Java | https://es.wikipedia.org/wiki/Java_(lenguaje_de_programaci%C3%B3n)
---

## Qué vas a construir {#goal}

Tres pequeños programas en Java: uno que cifra un archivo en una sola llamada, uno que cifra un archivo grande por partes sin cargarlo entero, y uno que firma un archivo para que cualquier cambio se detecte. El cifrado es híbrido postcuántico: X25519 y ML-KEM-768 acuerdan la clave y AES-256-GCM cifra el contenido.

Los archivos son un objetivo típico de "capturar ahora, descifrar después": una copia de seguridad o una exportación que se copia hoy puede guardarse hasta que exista una computadora cuántica. [Capturar ahora, descifrar después]({{page:harvest-now-decrypt-later}}) explica el riesgo.

## Paso 1: añadir la dependencia {#install}

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. Es un solo JAR sin dependencias, para Java 8 o superior.

## Paso 2: cifrar un archivo en una llamada {#small}

Para un archivo que cabe en memoria: léelo, séllalo y escribe el resultado.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class CifrarArchivo {
    static void cifrar(Path origen, Path destino, byte[] clavePublica) throws IOException {
        byte[] datos = Files.readAllBytes(origen);
        // El nombre del archivo queda ligado al contenido: el archivo solo se abre con este nombre.
        byte[] nombre = origen.getFileName().toString().getBytes(StandardCharsets.UTF_8);
        Files.write(destino, PqcVault.seal(datos, clavePublica, nombre));
    }

    static byte[] descifrar(Path sellado, String nombreOriginal, byte[] claveSecreta) throws IOException {
        return PqcVault.open(Files.readAllBytes(sellado), claveSecreta, nombreOriginal.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws IOException {
        KeyPair claves = PqcVault.generateKeypair();

        Path directorio = Files.createTempDirectory("vault");
        Path informe = directorio.resolve("informe.csv");
        Files.write(informe, "id,importe\n1,1000\n2,250\n".getBytes(StandardCharsets.UTF_8));

        Path sellado = directorio.resolve("informe.csv.sealed");
        cifrar(informe, sellado, claves.publicKey());
        System.out.println(Files.size(sellado) - Files.size(informe)); // 1155

        byte[] abierto = descifrar(sellado, "informe.csv", claves.secretKey());
        System.out.println(Arrays.equals(abierto, Files.readAllBytes(informe))); // true
    }
}
```

El programa que cifra solo necesita la clave pública. Una tarea de copias de seguridad, una exportación o un servicio que recibe archivos puede tenerla sin poder leer lo que escribió. La clave secreta se queda en el servicio que restaura o lee los archivos.

![Los bytes de un mensaje sellado por pqc-vault. La sobrecarga fija es de 1155 bytes.](figure:sealed-message)

El archivo cifrado ocupa 1155 bytes más que el original, sea cual sea su tamaño. Si el archivo se modifica, o se abre con otro nombre o con otra clave, `open` lanza `DecryptionFailedException` y no devuelve nada.

## ¿Qué tamaño puede tener el archivo? {#limits}

`seal` y `open` trabajan con arreglos en memoria. De ahí salen dos límites:

- Un arreglo de Java contiene como máximo unos 2 GiB, así que ese es el techo de una llamada.
- En el momento de mayor uso el contenido está varias veces en memoria: los datos, su copia dentro de la librería nativa y el resultado sellado en los dos lados. Cuenta con unas cuatro veces el tamaño del archivo.

Para archivos de unos pocos megabytes, una llamada es lo más sencillo y lo correcto. Para archivos más grandes, cifra por partes.

## Paso 3: cifrar un archivo grande por partes {#large}

pqc-vault no tiene una interfaz de flujo. Un archivo grande se divide en partes y cada parte se sella por separado. Lo que lo hace seguro son los datos asociados: cada parte se sella con el identificador del archivo, su posición y el número total de partes, de modo que una parte no puede quitarse, moverse ni sustituirse por una parte de otro archivo sin que `open` falle.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;

public class CifrarArchivoGrande {
    static final int PARTE = 1 << 20; // 1 MiB de datos en cada parte

    // A qué lugar pertenece una parte: qué archivo, qué posición, de cuántas.
    static byte[] lugar(String idArchivo, int indice, int total) {
        return (idArchivo + "/" + indice + "/" + total).getBytes(StandardCharsets.UTF_8);
    }

    static void cifrar(Path origen, Path destino, String idArchivo, byte[] clavePublica) throws IOException {
        int total = (int) Math.max(1, (Files.size(origen) + PARTE - 1) / PARTE);
        try (InputStream entrada = Files.newInputStream(origen);
                DataOutputStream salida = new DataOutputStream(Files.newOutputStream(destino))) {
            salida.writeInt(total);
            byte[] bufer = new byte[PARTE];
            for (int indice = 0; indice < total; indice++) {
                int longitud = llenar(entrada, bufer);
                byte[] sellado = PqcVault.seal(Arrays.copyOf(bufer, longitud), clavePublica, lugar(idArchivo, indice, total));
                salida.writeInt(sellado.length);
                salida.write(sellado);
            }
        }
    }

    static void descifrar(Path origen, Path destino, String idArchivo, byte[] claveSecreta) throws IOException {
        try (DataInputStream entrada = new DataInputStream(Files.newInputStream(origen));
                OutputStream salida = Files.newOutputStream(destino)) {
            int total = entrada.readInt();
            if (total < 1) {
                throw new IOException("no es un archivo escrito por cifrar");
            }
            for (int indice = 0; indice < total; indice++) {
                int longitud = entrada.readInt();
                if (longitud < PqcVault.SEAL_OVERHEAD || longitud > PARTE + PqcVault.SEAL_OVERHEAD) {
                    throw new IOException("no es un archivo escrito por cifrar");
                }
                byte[] sellado = new byte[longitud];
                entrada.readFully(sellado);
                salida.write(PqcVault.open(sellado, claveSecreta, lugar(idArchivo, indice, total)));
            }
            if (entrada.read() != -1) {
                throw new IOException("hay datos después de la última parte");
            }
        } catch (IOException | RuntimeException error) {
            // No queda nada de un archivo que no se abrió por completo.
            Files.deleteIfExists(destino);
            throw error;
        }
    }

    static int llenar(InputStream entrada, byte[] bufer) throws IOException {
        int lleno = 0;
        while (lleno < bufer.length) {
            int leido = entrada.read(bufer, lleno, bufer.length - lleno);
            if (leido < 0) {
                break;
            }
            lleno += leido;
        }
        return lleno;
    }

    public static void main(String[] args) throws IOException {
        KeyPair claves = PqcVault.generateKeypair();
        Path directorio = Files.createTempDirectory("vault");

        // Un archivo de 2,5 MiB: tres partes.
        byte[] contenido = new byte[5 * PARTE / 2];
        new Random(7).nextBytes(contenido);
        Path copia = directorio.resolve("copia.bin");
        Files.write(copia, contenido);

        Path sellado = directorio.resolve("copia.bin.sealed");
        cifrar(copia, sellado, "copias/2026-12-25", claves.publicKey());
        System.out.println(Files.size(sellado) - Files.size(copia)); // 3481: 3 partes de 1155 + 4, y 4 más

        Path restaurado = directorio.resolve("restaurado.bin");
        descifrar(sellado, restaurado, "copias/2026-12-25", claves.secretKey());
        System.out.println(Arrays.equals(Files.readAllBytes(restaurado), contenido)); // true
    }
}
```

Cada parte cuesta 1155 bytes y un acuerdo de clave, así que con partes de 1 MiB el archivo crece alrededor de un 0,1 por ciento. El uso de memoria se queda en unos pocos megabytes sea cual sea el tamaño del archivo.

Dos cosas que este formato no hace. No oculta el tamaño del archivo, y no impide que alguien sustituya el archivo entero por una copia completa más antigua hecha con el mismo identificador. Si eso importa, pon una versión o una fecha en el identificador, como hace el ejemplo.

## Paso 4: firmar un archivo {#sign}

El cifrado dice quién puede leer un archivo. Una firma dice quién lo escribió y que no ha cambiado. Para un archivo, firma su resumen SHA-256: el archivo se lee como un flujo y la firma es un archivo pequeño aparte.

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class FirmarArchivo {
    private static final byte[] CONTEXTO = "file-sha256/v1".getBytes(StandardCharsets.UTF_8);

    static byte[] resumen(Path archivo) throws IOException, NoSuchAlgorithmException {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        try (InputStream entrada = Files.newInputStream(archivo)) {
            byte[] bufer = new byte[1 << 16];
            for (int leido = entrada.read(bufer); leido != -1; leido = entrada.read(bufer)) {
                sha256.update(bufer, 0, leido);
            }
        }
        return sha256.digest();
    }

    public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
        KeyPair firmante = PqcVault.generateSigningKeypair();

        Path directorio = Files.createTempDirectory("vault");
        Path version = directorio.resolve("version.zip");
        Files.write(version, "los bytes de la version".getBytes(StandardCharsets.UTF_8));

        // Quien publica escribe la firma junto al archivo.
        Path archivoFirma = directorio.resolve("version.zip.sig");
        Files.write(archivoFirma, PqcVault.sign(resumen(version), firmante.secretKey(), CONTEXTO));
        System.out.println(Files.size(archivoFirma)); // 3379

        // Quien descarga los dos los comprueba con la clave pública de quien publica.
        byte[] firma = Files.readAllBytes(archivoFirma);
        System.out.println(PqcVault.verify(resumen(version), firma, firmante.publicKey(), CONTEXTO)); // true

        Files.write(version, "los bytes de otra version".getBytes(StandardCharsets.UTF_8));
        System.out.println(PqcVault.verify(resumen(version), firma, firmante.publicKey(), CONTEXTO)); // false
    }
}
```

La firma es híbrida, Ed25519 y ML-DSA-65 juntos. [ML-DSA en Java]({{page:java-ml-dsa}}) trata las firmas con más detalle.

## Antes de producción {#production}

- **Mantén la clave secreta lejos de los archivos.** Una clave secreta guardada junto a los archivos cifrados no protege nada. Guárdala en un gestor de secretos o en un servicio de gestión de claves.
- **Guarda un identificador de clave con cada archivo.** En el nombre del archivo o en tu catálogo, para poder rotar las claves. [Rotación de claves en Java]({{page:java-key-rotation}}) enseña cómo.
- **Borra el original con cuidado.** Cifrar una copia no elimina el archivo sin cifrar. Elimínalo cuando la copia cifrada se haya verificado.
- **Verifica una copia de seguridad restaurándola.** Un archivo que nunca se volvió a abrir todavía no es una copia de seguridad.

## Preguntas frecuentes {#faq}

### ¿Cómo cifro un archivo en Java?

Lee el archivo en un arreglo de bytes, llama a `PqcVault.seal(data, publicKey, name)` y escribe el resultado. Para descifrar, llama a `PqcVault.open(sealed, secretKey, name)`. La clave se acuerda con X25519 y ML-KEM-768 juntos y el contenido se cifra con AES-256-GCM.

### ¿Cómo cifro un archivo grande en Java?

Divídelo en partes, por ejemplo de 1 MiB, y sella cada parte con unos datos asociados que nombren el archivo, la posición de la parte y el número de partes. El archivo nunca tiene que estar entero en memoria, y las partes no pueden quitarse ni reordenarse.

### ¿Puedo cifrar un archivo con una contraseña?

Con pqc-vault no. Cifra hacia una clave pública y descifra con una clave secreta, y no deriva claves a partir de contraseñas. Eso encaja con los servicios, donde el programa que escribe un archivo no debe poder leerlo.

### ¿Otro lenguaje puede descifrar el archivo?

Sí. Los paquetes de pqc-vault para Node.js, Python y Rust leen el mismo formato sellado, así que un archivo sellado en Java se abre ahí con la misma clave secreta. La disposición de las partes del paso 3 es propia de este ejemplo, así que quien lea tiene que seguir la misma disposición.

### ¿El archivo cifrado está seguro frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 juntos, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer el archivo. AES-256 conserva un margen amplio frente al algoritmo de Grover, como explica [AES-256 y la computación cuántica]({{page:aes-256-quantum}}).

## Fuentes {#sources}

- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- NIST, [SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [Documentación de pqc-vault]({{page:index}}): la API completa, los tamaños y los códigos de error
- [Encriptación postcuántica en Java]({{page:java-tutorial}}): el tutorial paso a paso de toda la librería
