package mx.sep.dec.validator;

import mx.sep.dec.config.SchemaPathProperties;
import mx.sep.dec.exception.SepDomainException;
import mx.sep.dec.repository.PadronCatalogosRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.DefaultResourceLoader;
import org.w3c.dom.Document;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Aquí pruebo mis reglas de negocio de la SEP: exclusión de materias Complementarias
 * y bloqueo cuando una escuela intenta suplantar a otra (BR-03).
 */
class ReglasNegocioDecValidatorTest {

    private XmlXsdValidator xmlValidator;
    private ReglasNegocioDecValidator reglasValidator;

    @BeforeEach
    void prepararComponentes() {
        this.xmlValidator = new XmlXsdValidator(new SchemaPathProperties(), new DefaultResourceLoader());
        this.reglasValidator = new ReglasNegocioDecValidator(new PadronCatalogosRepository());
    }

    @Test
    void debeAprobarReglasConMateriaComplementariaExcluida() throws Exception {
        // Aquí valido un certificado con 2 materias obligatorias y 1 complementaria bien calculado
        String xml = Files.readString(Path.of("src/test/resources/xml/dec_valido_v3.xml"), StandardCharsets.UTF_8);
        Document doc = xmlValidator.validarYParsear(xml);

        assertDoesNotThrow(() -> reglasValidator.validarReglas(doc, "31234"));
    }

    @Test
    void debeRechazarSiSeSumaMateriaComplementariaAlPromedio() throws Exception {
        // Aquí meto un XML donde sumaron erróneamente la materia Complementaria al promedio y créditos
        String xmlError = Files.readString(Path.of("src/test/resources/xml/dec_error_complementaria.xml"), StandardCharsets.UTF_8);
        Document doc = xmlValidator.validarYParsear(xmlError);

        SepDomainException ex = assertThrows(SepDomainException.class,
                () -> reglasValidator.validarReglas(doc, "31234"));

        assertEquals(304, ex.getCodigoSep());
        assertEquals("REGLA_NEGOCIO_SEP", ex.getCategoria());
    }

    @Test
    void debeBloquearSuplantacionDeOtraEscuela() throws Exception {
        // Aquí simulo que la escuela 99999 intenta mandar un XML con los datos de la escuela 31234 (BR-03)
        String xml = Files.readString(Path.of("src/test/resources/xml/dec_valido_v3.xml"), StandardCharsets.UTF_8);
        Document doc = xmlValidator.validarYParsear(xml);

        SepDomainException ex = assertThrows(SepDomainException.class,
                () -> reglasValidator.validarReglas(doc, "99999"));

        assertEquals(103, ex.getCodigoSep());
        assertEquals("SUPLANTACION_IPES", ex.getCategoria());
    }
}
