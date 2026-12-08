package mx.sep.dec.validator;

import mx.sep.dec.config.SchemaPathProperties;
import mx.sep.dec.exception.SepDomainException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.DefaultResourceLoader;
import org.w3c.dom.Document;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Aquí pruebo de forma aislada mi validador de XML y XSD v3.0 para comprobar
 * que acepta certificados bien hechos y bloquea ataques XXE o caracteres prohibidos.
 */
class XmlXsdValidatorTest {

    private XmlXsdValidator validator;

    @BeforeEach
    void prepararValidador() {
        SchemaPathProperties props = new SchemaPathProperties();
        this.validator = new XmlXsdValidator(props, new DefaultResourceLoader());
    }

    @Test
    void debeAceptarXmlDecV3Valido() throws Exception {
        // Aquí cargo un XML de prueba correcto y confirmo que pasa sin errores
        String xml = Files.readString(Path.of("src/test/resources/xml/dec_valido_v3.xml"), StandardCharsets.UTF_8);
        Document doc = validator.validarYParsear(xml);

        assertNotNull(doc);
        assertEquals("Dec", doc.getDocumentElement().getLocalName());
    }

    @Test
    void debeBloquearAtaqueXxeConCodigo201() throws Exception {
        // Aquí pruebo un archivo con <!DOCTYPE y <!ENTITY para asegurarme de que mi defensa anti-XXE lo frena (BR-04)
        String xmlMalicioso = Files.readString(Path.of("src/test/resources/xml/dec_ataque_xxe.xml"), StandardCharsets.UTF_8);

        SepDomainException ex = assertThrows(SepDomainException.class,
                () -> validator.validarYParsear(xmlMalicioso));

        assertEquals(201, ex.getCodigoSep());
        assertEquals("SEGURIDAD_XML_XXE", ex.getCategoria());
    }

    @Test
    void debeRechazarCaracterPipeProhibidoConCodigo202() throws Exception {
        // Aquí meto un carácter '|' dentro del nombre de una materia y confirmo que se rechaza
        String xmlConPipe = Files.readString(Path.of("src/test/resources/xml/dec_error_pipe.xml"), StandardCharsets.UTF_8);

        SepDomainException ex = assertThrows(SepDomainException.class,
                () -> validator.validarYParsear(xmlConPipe));

        assertEquals(202, ex.getCodigoSep());
        assertEquals("CARACTER_PROHIBIDO_SEP", ex.getCategoria());
    }
}
