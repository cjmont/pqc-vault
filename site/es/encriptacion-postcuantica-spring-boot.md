---
key: java-spring-boot
slug: encriptacion-postcuantica-spring-boot
requires: maven
headline: Encriptación postcuántica en Spring Boot: cifrar columnas de la base de datos
title: Encriptación postcuántica en Spring Boot: columnas JPA
description: Cifra columnas de la base de datos en Spring Boot con X25519 y ML-KEM-768: claves desde la configuración, un servicio, un conversor JPA y una prueba, de un proyecto real.
tagline: Un servicio Spring Boot que guarda datos personales cifrados con criptografía postcuántica, archivo por archivo.
about: Spring Boot | https://en.wikipedia.org/wiki/Spring_Boot
---

## Qué vas a construir {#goal}

Una aplicación Spring Boot que guarda cifrado en la base de datos el número de cuenta bancaria de un cliente. La entidad trabaja con texto claro, la columna contiene texto cifrado, y el servicio puede funcionar solo con la clave pública, de modo que una instancia que escribe registros no puede volver a leerlos.

El cifrado es híbrido postcuántico: X25519 y ML-KEM-768 acuerdan la clave y AES-256-GCM cifra el valor. Cada archivo de esta página forma parte de un [proyecto de ejemplo en el repositorio](https://github.com/cjmont/pqc-vault/tree/main/examples/spring-boot) con sus propias pruebas. Se ejecutó con Spring Boot 4.2.1 y con Spring Boot 3.5.16. El código es el del proyecto, con los comentarios traducidos.

## Paso 1: añadir la dependencia {#install}

Junto a `spring-boot-starter-data-jpa` en tu `pom.xml`:

```xml
<dependency>
  <groupId>io.github.cjmont</groupId>
  <artifactId>pqc-vault</artifactId>
  <version>{{version}}</version>
</dependency>
```

Con Gradle: `implementation("io.github.cjmont:pqc-vault:{{version}}")`. Es un solo JAR sin dependencias. Funciona dentro del JAR ejecutable que construye Spring Boot.

## Paso 2: crear las claves y configurarlas {#keys}

Crea un par de claves una vez, fuera de la aplicación. Este programa imprime las dos mitades como texto base64:

```java
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.util.Base64;

public class GenerarClaves {
    public static void main(String[] args) {
        KeyPair claves = PqcVault.generateKeypair();
        System.out.println("PQCVAULT_PUBLIC_KEY=" + Base64.getEncoder().encodeToString(claves.publicKey()));
        System.out.println("PQCVAULT_SECRET_KEY=" + Base64.getEncoder().encodeToString(claves.secretKey()));
    }
}
```

Guarda los dos valores en tu gestor de secretos y entrégalos a la aplicación como variables de entorno. `application.properties` las lee:

```properties
# Las claves como texto base64, desde el entorno. Un servicio que solo
# escribe registros deja PQCVAULT_SECRET_KEY sin definir.
pqcvault.public-key=${PQCVAULT_PUBLIC_KEY}
pqcvault.secret-key=${PQCVAULT_SECRET_KEY:}
```

Un record enlaza las dos propiedades:

```java
package com.example.vault;

import org.springframework.boot.context.properties.ConfigurationProperties;

// Las claves como texto base64: pqcvault.public-key y pqcvault.secret-key.
@ConfigurationProperties("pqcvault")
public record VaultProperties(String publicKey, String secretKey) {
}
```

La clase de la aplicación activa la búsqueda de propiedades de configuración:

```java
package com.example.vault;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class VaultApplication {
    public static void main(String[] args) {
        SpringApplication.run(VaultApplication.class, args);
    }
}
```

## Paso 3: un servicio que cifra y descifra {#service}

Un solo bean guarda las claves y hace las dos operaciones. Comprueba las claves cuando arranca la aplicación, así que una clave equivocada detiene el despliegue en lugar de fallar en la primera petición.

```java
package com.example.vault;

import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import org.springframework.stereotype.Service;

@Service
public class RecordCipher {
    private final byte[] publicKey;
    private final byte[] secretKey;

    public RecordCipher(VaultProperties properties) {
        this.publicKey = Base64.getDecoder().decode(properties.publicKey());
        // Un servicio que solo escribe registros no recibe la clave secreta.
        String secret = properties.secretKey();
        this.secretKey = secret == null || secret.isEmpty() ? null : Base64.getDecoder().decode(secret);

        // Fallar al arrancar, no en la primera petición: una clave que no es válida lanza aquí.
        PqcVault.seal(new byte[0], publicKey);
        if (secretKey != null && !Arrays.equals(PqcVault.publicKeyFromSecret(secretKey), publicKey)) {
            throw new IllegalStateException("pqcvault.public-key and pqcvault.secret-key are not a pair");
        }
    }

    // El lugar dice a dónde pertenece el valor, por ejemplo "customers/842/note".
    // No se guarda: el valor solo vuelve a abrirse con el mismo lugar.
    public byte[] seal(String text, String place) {
        return PqcVault.seal(text.getBytes(StandardCharsets.UTF_8), publicKey, bytes(place));
    }

    public String open(byte[] sealed, String place) {
        if (secretKey == null) {
            throw new IllegalStateException("this service has no secret key: it writes records and cannot read them");
        }
        return new String(PqcVault.open(sealed, secretKey, bytes(place)), StandardCharsets.UTF_8);
    }

    private static byte[] bytes(String place) {
        return place == null ? null : place.getBytes(StandardCharsets.UTF_8);
    }
}
```

Los métodos de `PqcVault` son estáticos, seguros entre hilos y bloqueantes, así que un solo bean atiende todas las peticiones.

## Paso 4: cifrar una columna con un conversor JPA {#converter}

Un conversor de atributos de JPA cifra de camino a la base de datos y descifra de vuelta. Spring Boot permite que Hibernate cree el conversor como un bean, así que recibe `RecordCipher` en su constructor.

```java
package com.example.vault;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;

@Converter
public class SealedStringConverter implements AttributeConverter<String, byte[]> {
    private final RecordCipher cipher;

    public SealedStringConverter(RecordCipher cipher) {
        this.cipher = cipher;
    }

    @Override
    public byte[] convertToDatabaseColumn(String value) {
        return value == null ? null : cipher.seal(value, null);
    }

    @Override
    public String convertToEntityAttribute(byte[] column) {
        return column == null ? null : cipher.open(column, null);
    }
}
```

La entidad nombra el conversor en el campo. El resto del código lee y escribe `iban` como un `String`.

```java
package com.example.vault;

import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class Customer {
    @Id
    @GeneratedValue
    private Long id;

    private String name;

    // Se guarda cifrado: la columna contiene el texto más 1155 bytes.
    @Convert(converter = SealedStringConverter.class)
    @Column(length = 4096)
    private String iban;

    // Lo sella CustomerNotes, que lo liga a esta fila.
    @Column(length = 8192)
    private byte[] sealedNote;

    protected Customer() {
    }

    public Customer(String name, String iban) {
        this.name = name;
        this.iban = iban;
    }

    public Long getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getIban() {
        return iban;
    }

    public byte[] getSealedNote() {
        return sealedNote;
    }

    public void setSealedNote(byte[] sealedNote) {
        this.sealedNote = sealedNote;
    }
}
```

```java
package com.example.vault;

import org.springframework.data.jpa.repository.JpaRepository;

public interface CustomerRepository extends JpaRepository<Customer, Long> {
}
```

Tres cosas que conviene saber de una columna cifrada:

- **Tamaño.** La columna necesita la longitud del texto más 1155 bytes. Una columna binaria sin longitud es de 255 bytes en muchas bases de datos, que es demasiado poco.
- **Sin búsquedas.** Cada cifrado del mismo texto da bytes distintos, así que la base de datos no puede filtrar, ordenar ni indexar por esta columna. Si necesitas encontrar un cliente por el valor, guarda en otra columna un hash con clave del valor (un HMAC con una clave aparte) y busca por ella.
- **Sin vínculo con la fila.** Un conversor ve el valor y no la fila a la que pertenece, así que un valor sellado copiado a otra fila se sigue abriendo allí. El paso siguiente cierra ese hueco.

## Paso 5: ligar un valor a su fila {#bind}

Cuando un valor solo debe ser válido en su propia fila, séllalo en un servicio que conozca el identificador y pasa el lugar como datos asociados.

```java
package com.example.vault;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CustomerNotes {
    private final CustomerRepository customers;
    private final RecordCipher cipher;

    public CustomerNotes(CustomerRepository customers, RecordCipher cipher) {
        this.customers = customers;
        this.cipher = cipher;
    }

    @Transactional
    public void write(long id, String note) {
        Customer customer = customers.findById(id).orElseThrow();
        customer.setSealedNote(cipher.seal(note, place(id)));
    }

    @Transactional(readOnly = true)
    public String read(long id) {
        Customer customer = customers.findById(id).orElseThrow();
        return cipher.open(customer.getSealedNote(), place(id));
    }

    private static String place(long id) {
        return "customers/" + id + "/note";
    }
}
```

Una nota copiada del cliente 1 al cliente 2 ya no se abre: `open` lanza `DecryptionFailedException`, porque el lugar es distinto.

## Paso 6: probarlo {#test}

La prueba crea un par de claves para sí misma, así que no necesita secretos. Comprueba lo que hay en la columna, no solo lo que devuelve la entidad.

```java
package com.example.vault;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.cjmont.pqcvault.DecryptionFailedException;
import io.github.cjmont.pqcvault.KeyPair;
import io.github.cjmont.pqcvault.PqcVault;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest
class VaultApplicationTests {
    private static final KeyPair KEYS = PqcVault.generateKeypair();

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("pqcvault.public-key", () -> Base64.getEncoder().encodeToString(KEYS.publicKey()));
        registry.add("pqcvault.secret-key", () -> Base64.getEncoder().encodeToString(KEYS.secretKey()));
    }

    @Autowired
    CustomerRepository customers;

    @Autowired
    CustomerNotes notes;

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void theColumnIsEncryptedAndReadsBack() {
        String iban = "ES9121000418450200051332";
        Long id = customers.save(new Customer("Ada Lovelace", iban)).getId();

        byte[] stored = jdbc.queryForObject("select iban from customer where id = ?", byte[].class, id);
        assertEquals(iban.length() + PqcVault.SEAL_OVERHEAD, stored.length);
        assertFalse(new String(stored, StandardCharsets.ISO_8859_1).contains(iban));

        assertEquals(iban, customers.findById(id).orElseThrow().getIban());
    }

    @Test
    void aNoteOnlyOpensInItsOwnRow() {
        Long first = customers.save(new Customer("Ada Lovelace", "ES9121000418450200051332")).getId();
        Long second = customers.save(new Customer("Grace Hopper", "ES7921000813610123456789")).getId();

        notes.write(first, "prefers email");
        assertEquals("prefers email", notes.read(first));

        // Alguien copia la nota sellada a otro cliente.
        jdbc.update("update customer set sealed_note = (select sealed_note from customer where id = ?) where id = ?",
                first, second);
        assertThrows(DecryptionFailedException.class, () -> notes.read(second));
    }
}
```

## Ejecutarlo {#run}

- **Java 24 y posteriores** imprimen un aviso cuando una librería carga código nativo. Arranca la aplicación con `--enable-native-access=ALL-UNNAMED`, por ejemplo mediante la variable de entorno `JAVA_TOOL_OPTIONS`.
- **El JAR ejecutable funciona tal cual.** La librería nativa se lee del JAR anidado y se desempaqueta en el directorio temporal en la primera llamada.
- **Un directorio temporal sin permiso de ejecución** no puede cargar una librería. Indica otro directorio con `-Dpqcvault.tmpdir=/ruta`.
- **Contenedores.** El JAR lleva la librería para Linux con glibc y con musl, en x64 y arm64, así que las imágenes de Debian, Ubuntu y Alpine funcionan sin instalar nada.

## Antes de producción {#production}

- **Dos tipos de instancia.** Los servicios que solo escriben registros reciben `PQCVAULT_PUBLIC_KEY`. Solo el servicio que los lee recibe `PQCVAULT_SECRET_KEY`.
- **Nunca registres los valores.** Mantén las claves y los campos descifrados fuera de los logs, de los mensajes de error y de `toString()`.
- **Planifica la rotación.** Guarda un identificador de clave junto a los valores sellados. [Rotación de claves en Java]({{page:java-key-rotation}}) muestra un ejemplo completo.
- **Filas existentes.** Una columna que ya contiene texto claro hay que migrarla: lee cada fila, escríbela de nuevo a través del conversor y después elimina la columna antigua.

## Preguntas frecuentes {#faq}

### ¿Cómo cifro una columna de la base de datos en Spring Boot?

Escribe un `AttributeConverter<String, byte[]>` de JPA que llame a `PqcVault.seal` en `convertToDatabaseColumn` y a `PqcVault.open` en `convertToEntityAttribute`, y nómbralo en el campo con `@Convert`. Dale a la columna la longitud del texto más 1155 bytes.

### ¿Puedo buscar u ordenar por una columna cifrada?

No. Cada cifrado del mismo valor da bytes distintos. Para búsquedas exactas, guarda en otra columna un hash con clave del valor (un HMAC con una clave aparte) y consulta por ella.

### ¿Dónde guardo las claves en Spring Boot?

En un gestor de secretos, entregadas a la aplicación como variables de entorno o mediante tu servidor de configuración. Nunca en el `application.properties` del repositorio. La clave pública no es secreta, pero tenerla en la configuración permite rotar las dos juntas.

### ¿Funciona con Spring Boot 3?

Sí. El proyecto de ejemplo de esta página pasa sus pruebas con Spring Boot 4.2.1 y con Spring Boot 3.5.16. Los dos usan los paquetes `jakarta.persistence`, así que el código es el mismo.

### ¿La librería nativa funciona en un JAR ejecutable de Spring Boot y en Docker?

Sí. La librería se carga desde el JAR anidado, y el JAR lleva compilaciones para Linux con glibc y con musl, macOS y Windows, en x64 y arm64.

### ¿Los datos están seguros frente a las computadoras cuánticas?

La clave se acuerda con X25519 y ML-KEM-768 juntos, y no se conoce ningún ataque cuántico contra ML-KEM-768. Un atacante tiene que romper los dos para leer una columna.

## Fuentes {#sources}

- [El proyecto de ejemplo de esta página](https://github.com/cjmont/pqc-vault/tree/main/examples/spring-boot), con sus pruebas
- Spring Boot, [Externalized Configuration](https://docs.spring.io/spring-boot/reference/features/external-config.html)
- Jakarta Persistence, [AttributeConverter](https://jakarta.ee/specifications/persistence/3.2/apidocs/jakarta.persistence/jakarta/persistence/AttributeConverter.html)
- OpenJDK, [JEP 472: Prepare to Restrict the Use of JNI](https://openjdk.org/jeps/472)
- [Encriptación postcuántica en Java]({{page:java-tutorial}}): el tutorial paso a paso de toda la librería
