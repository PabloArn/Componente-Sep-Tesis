package mx.sep.dec;

import mx.sep.dec.config.SchemaPathProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Aquí es donde arranca todo mi componente de certificación electrónica de la SEP.
 */
@SpringBootApplication
@EnableConfigurationProperties(SchemaPathProperties.class)
public class DecSepApplication {

    public static void main(String[] args) {
        // Aquí enciendo el servidor de Spring Boot con toda la configuración del proyecto
        SpringApplication.run(DecSepApplication.class, args);
    }
}
