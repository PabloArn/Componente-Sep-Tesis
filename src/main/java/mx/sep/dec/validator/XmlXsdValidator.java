package mx.sep.dec.validator;

import mx.sep.dec.config.SchemaPathProperties;
import mx.sep.dec.exception.SepDomainException;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.util.Locale;

/**
 * Aquí reviso que el archivo XML que manda la escuela sea seguro (sin ataques XXE),
 * que esté bien formado y que cumpla al 100% con el esquema oficial IPESCertificado1_0.xsd (v3.0).
 */
@Component
public class XmlXsdValidator {

    private final Schema schemaDecV3;

    public XmlXsdValidator(SchemaPathProperties properties, ResourceLoader resourceLoader) {
        // Aquí cargo una sola vez el esquema XSD local al encender el servidor para validar más rápido (ADR-03)
        this.schemaDecV3 = cargarEsquemaLocalSeguro(properties.getXsdPath(), resourceLoader);
    }

    private Schema cargarEsquemaLocalSeguro(String xsdPath, ResourceLoader resourceLoader) {
        try {
            SchemaFactory schemaFactory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
            // Aquí bloqueo que el validador intente descargar archivos de internet (OWASP ASVS V5.5)
            schemaFactory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            schemaFactory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");

            Resource resource = resourceLoader.getResource(xsdPath);
            try (InputStream is = resource.getInputStream()) {
                return schemaFactory.newSchema(new javax.xml.transform.stream.StreamSource(is));
            }
        } catch (SAXException | IOException e) {
            throw new IllegalStateException("No pude cargar el esquema XSD local desde: " + xsdPath, e);
        }
    }

    /**
     * Aquí hago la revisión completa del XML: freno ataques XXE, valido el XSD y prohíbo el carácter '|'.
     */
    public Document validarYParsear(String xmlTexto) {
        if (xmlTexto == null || xmlTexto.isBlank()) {
            throw new SepDomainException(201, HttpStatus.BAD_REQUEST, "SINTAXIS_XML_SEP",
                    "El contenido XML llegó vacío.");
        }

        // Paso 1: Aquí freno de inmediato cualquier intento de ataque XXE o XML Bomb (BR-04)
        String xmlMayusculas = xmlTexto.toUpperCase(Locale.ROOT);
        if (xmlMayusculas.contains("<!DOCTYPE") || xmlMayusculas.contains("<!ENTITY")) {
            throw new SepDomainException(201, HttpStatus.BAD_REQUEST, "SEGURIDAD_XML_XXE",
                    "Se bloqueó el XML porque contiene declaraciones DOCTYPE o ENTITY no permitidas (protección anti-XXE).");
        }

        // Paso 2: Aquí leo el XML con un lector endurecido (sin DTDs ni entidades externas)
        Document document = parsearConLectorSeguro(xmlTexto);

        // Paso 3: Aquí reviso que ningún dato traiga el carácter '|' ni espacios sobrantes a los lados
        validarAtributosLimpiosYSinPipe(document.getDocumentElement());

        // Paso 4: Aquí comparo toda la estructura del XML contra el esquema oficial IPESCertificado1_0.xsd
        try {
            Validator validator = schemaDecV3.newValidator();
            validator.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            validator.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            validator.validate(new DOMSource(document));
        } catch (SAXException e) {
            throw new SepDomainException(203, HttpStatus.BAD_REQUEST, "ESQUEMA_XSD_V3",
                    "El archivo XML no cumple con la estructura oficial XSD v3.0 de la SEP: " + e.getMessage());
        } catch (IOException e) {
            throw new SepDomainException(500, HttpStatus.INTERNAL_SERVER_ERROR, "ERROR_VALIDACION_XSD",
                    "Ocurrió un problema interno al validar el esquema XML.");
        }

        return document;
    }

    private Document parsearConLectorSeguro(String xmlTexto) {
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            // Aquí apago todas las funciones peligrosas del lector XML de Java (BR-04 / OWASP ASVS V5.5)
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);

            DocumentBuilder builder = dbf.newDocumentBuilder();
            return builder.parse(new InputSource(new StringReader(xmlTexto)));
        } catch (ParserConfigurationException e) {
            throw new SepDomainException(500, HttpStatus.INTERNAL_SERVER_ERROR, "CONFIGURACION_XML",
                    "No se pudo inicializar el lector seguro de XML.");
        } catch (SAXException | IOException e) {
            throw new SepDomainException(201, HttpStatus.BAD_REQUEST, "XML_MAL_FORMADO",
                    "El archivo enviado no tiene una estructura XML bien formada.");
        }
    }

    private void validarAtributosLimpiosYSinPipe(Element elemento) {
        // Aquí recorro cada atributo del nodo actual para asegurarme de que no rompa la Cadena Original
        NamedNodeMap atributos = elemento.getAttributes();
        for (int i = 0; i < atributos.getLength(); i++) {
            Node attr = atributos.item(i);
            String nombreAttr = attr.getNodeName();
            String valorAttr = attr.getNodeValue();

            // Ignoro las declaraciones de namespace (xmlns)
            if (nombreAttr.startsWith("xmlns")) {
                continue;
            }

            // La SEP prohíbe el carácter '|' porque es el separador oficial de la Cadena Original
            if (valorAttr.contains("|")) {
                throw new SepDomainException(202, HttpStatus.BAD_REQUEST, "CARACTER_PROHIBIDO_SEP",
                        "El atributo '" + nombreAttr + "' en <" + elemento.getLocalName()
                                + "> contiene el carácter prohibido '|'.");
            }

            // Aquí reviso que el texto no traiga espacios sobrantes al inicio o al final (whiteSpace collapse)
            if (!valorAttr.isEmpty() && !valorAttr.equals(valorAttr.trim())) {
                throw new SepDomainException(202, HttpStatus.BAD_REQUEST, "ESPACIOS_INVALIDOS_SEP",
                        "El atributo '" + nombreAttr + "' en <" + elemento.getLocalName()
                                + "> tiene espacios sobrantes al principio o al final.");
            }
        }

        // Aquí repito la misma revisión de forma recursiva con todos los nodos hijos
        NodeList hijos = elemento.getChildNodes();
        for (int i = 0; i < hijos.getLength(); i++) {
            Node hijo = hijos.item(i);
            if (hijo.getNodeType() == Node.ELEMENT_NODE) {
                validarAtributosLimpiosYSinPipe((Element) hijo);
            }
        }
    }
}
