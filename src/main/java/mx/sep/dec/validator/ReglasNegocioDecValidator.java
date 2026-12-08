package mx.sep.dec.validator;

import mx.sep.dec.exception.SepDomainException;
import mx.sep.dec.repository.PadronCatalogosRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.math.BigDecimal;
import java.math.RoundingMode;

/**
 * Aquí reviso que los datos académicos dentro del XML tengan sentido y cumplan con las reglas de la SEP:
 * 1) Que la escuela no intente hacerse pasar por otra (BR-03).
 * 2) Que las claves existan en los catálogos oficiales de la SEP.
 * 3) Que el promedio y los créditos estén bien sumados (excluyendo materias Complementarias).
 */
@Component
public class ReglasNegocioDecValidator {

    private static final String SEP_NS = "https://www.siged.sep.gob.mx/certificados/";
    private static final String CLAVE_ASIGNATURA_COMPLEMENTARIA = "266";

    private final PadronCatalogosRepository repository;

    public ReglasNegocioDecValidator(PadronCatalogosRepository repository) {
        this.repository = repository;
    }

    public void validarReglas(Document doc, String idEntidadAutenticada) {
        Element raizDec = doc.getDocumentElement();

        // 1. Aquí saco los nodos principales del certificado para revisarlos uno por uno
        Element servicioFirmante = obtenerElementoUnico(doc, "ServicioFirmante");
        Element ipes = obtenerElementoUnico(doc, "Ipes");
        Element responsable = obtenerElementoUnico(doc, "Responsable");
        Element rvoe = obtenerElementoUnico(doc, "Rvoe");
        Element carrera = obtenerElementoUnico(doc, "Carrera");
        Element alumno = obtenerElementoUnico(doc, "Alumno");
        Element expedicion = obtenerElementoUnico(doc, "Expedicion");
        Element asignaturas = obtenerElementoUnico(doc, "Asignaturas");

        // 2. Aquí hago la validación cruzada contra suplantación de escuelas (BR-03 / Capa 2)
        String idEntidadXml = servicioFirmante.getAttribute("idEntidad");
        String idNombreInst = ipes.getAttribute("idNombreInstitucion");
        String numeroRvoe = rvoe.getAttribute("numero");
        String noCertificado = raizDec.getAttribute("noCertificadoResponsable");

        if (!idEntidadAutenticada.equals(idEntidadXml) || !repository.coincideNombreInstitucion(idEntidadAutenticada, idNombreInst)) {
            throw new SepDomainException(103, HttpStatus.FORBIDDEN, "SUPLANTACION_IPES",
                    "La escuela autenticada en el canal no coincide con los datos de <ServicioFirmante> o <Ipes> del XML.");
        }

        if (!repository.perteneceRvoeAIpes(idEntidadAutenticada, numeroRvoe)) {
            throw new SepDomainException(104, HttpStatus.FORBIDDEN, "RVOE_NO_AUTORIZADO",
                    "El acuerdo RVOE '" + numeroRvoe + "' no está registrado como vigente para esta institución.");
        }

        if (!repository.esCertificadoActivoDeIpes(idEntidadAutenticada, noCertificado)) {
            throw new SepDomainException(104, HttpStatus.FORBIDDEN, "CERTIFICADO_NO_AUTORIZADO",
                    "El certificado '" + noCertificado + "' no figura como activo para esta institución.");
        }

        // 3. Aquí verifico que todas las claves oficiales existan en los catálogos de la SEP
        validarCatalogosOficiales(ipes, responsable, carrera, alumno, expedicion);

        // 4. Aquí compruebo las cuentas de materias, créditos y promedio (Regla 6.1.9 SEP)
        validarAritmeticaDeAsignaturas(carrera, asignaturas);
    }

    private void validarCatalogosOficiales(Element ipes, Element responsable, Element carrera,
                                           Element alumno, Element expedicion) {
        if (!repository.existeEntidadFederativa(ipes.getAttribute("idEntidadFederativa"))) {
            throw new SepDomainException(301, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                    "La clave de entidad federativa en <Ipes> no existe en el catálogo oficial de la SEP.");
        }
        if (!repository.existeCargo(responsable.getAttribute("idCargo"))) {
            throw new SepDomainException(301, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                    "La clave de cargo en <Responsable> no existe en el catálogo oficial de la SEP.");
        }
        if (!repository.existeTipoPeriodo(carrera.getAttribute("idTipoPeriodo"))) {
            throw new SepDomainException(301, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                    "La clave de tipo de periodo en <Carrera> no existe en el catálogo oficial de la SEP.");
        }
        if (!repository.existeNivelEstudios(carrera.getAttribute("idNivelEstudios"))) {
            throw new SepDomainException(301, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                    "La clave de nivel de estudios en <Carrera> no existe en el catálogo oficial de la SEP.");
        }
        if (!repository.existeGenero(alumno.getAttribute("idGenero"))) {
            throw new SepDomainException(301, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                    "La clave de género en <Alumno> no es válida (debe ser 250 o 251).");
        }
        if (!repository.existeTipoCertificacion(expedicion.getAttribute("idTipoCertificacion"))) {
            throw new SepDomainException(301, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                    "La clave de tipo de certificación en <Expedicion> no es válida (debe ser 79 Total u 80 Parcial).");
        }
    }

    private void validarAritmeticaDeAsignaturas(Element carrera, Element asignaturas) {
        BigDecimal califMin = new BigDecimal(carrera.getAttribute("calificacionMinima"));
        BigDecimal califMax = new BigDecimal(carrera.getAttribute("calificacionMaxima"));

        int totalDeclarado = Integer.parseInt(asignaturas.getAttribute("total"));
        int asignadasDeclaradas = Integer.parseInt(asignaturas.getAttribute("asignadas"));
        BigDecimal promedioDeclarado = new BigDecimal(asignaturas.getAttribute("promedio"));
        BigDecimal creditosObtenidosDeclarados = new BigDecimal(asignaturas.getAttribute("creditosObtenidos"));

        NodeList listaMaterias = asignaturas.getElementsByTagNameNS(SEP_NS, "Asignatura");
        int asignadasReales = listaMaterias.getLength();

        // Aquí voy acumulando solo las materias que sí cuentan para el promedio y los créditos
        int totalComputables = 0;
        BigDecimal sumaCalificaciones = BigDecimal.ZERO;
        BigDecimal sumaCreditos = BigDecimal.ZERO;

        for (int i = 0; i < asignadasReales; i++) {
            Element mat = (Element) listaMaterias.item(i);
            String tipoAsig = mat.getAttribute("idTipoAsignatura");

            if (!repository.existeTipoAsignatura(tipoAsig)) {
                throw new SepDomainException(302, HttpStatus.UNPROCESSABLE_ENTITY, "CATALOGO_SEP",
                        "La materia '" + mat.getAttribute("nombre") + "' tiene un idTipoAsignatura fuera del catálogo SEP.");
            }

            BigDecimal calif = new BigDecimal(mat.getAttribute("calificacion"));
            BigDecimal creditos = new BigDecimal(mat.getAttribute("creditos"));

            // Aquí reviso que la calificación no se salga de la escala permitida por la carrera
            if (calif.compareTo(califMin) < 0 || calif.compareTo(califMax) > 0) {
                throw new SepDomainException(303, HttpStatus.UNPROCESSABLE_ENTITY, "REGLA_NEGOCIO_SEP",
                        "La calificación de la materia '" + mat.getAttribute("nombre")
                                + "' está fuera del rango permitido (" + califMin + " a " + califMax + ").");
            }

            // Aquí aplico la regla 6.1.9 de la SEP: las Complementarias (266) NO suman al promedio ni a los créditos
            if (!CLAVE_ASIGNATURA_COMPLEMENTARIA.equals(tipoAsig)) {
                totalComputables++;
                sumaCalificaciones = sumaCalificaciones.add(calif);
                sumaCreditos = sumaCreditos.add(creditos);
            }
        }

        if (asignadasReales != asignadasDeclaradas) {
            throw new SepDomainException(304, HttpStatus.UNPROCESSABLE_ENTITY, "REGLA_NEGOCIO_SEP",
                    "El atributo 'asignadas' (" + asignadasDeclaradas + ") no coincide con el número real de materias (" + asignadasReales + ").");
        }

        if (totalComputables != totalDeclarado || totalComputables == 0) {
            throw new SepDomainException(304, HttpStatus.UNPROCESSABLE_ENTITY, "REGLA_NEGOCIO_SEP",
                    "El atributo 'total' (" + totalDeclarado + ") no coincide con las materias computables (" + totalComputables
                            + "). Recuerda excluir las materias Complementarias.");
        }

        if (sumaCreditos.compareTo(creditosObtenidosDeclarados) != 0) {
            throw new SepDomainException(304, HttpStatus.UNPROCESSABLE_ENTITY, "REGLA_NEGOCIO_SEP",
                    "Los créditos obtenidos declarados (" + creditosObtenidosDeclarados
                            + ") no coinciden con la suma real (" + sumaCreditos + ") excluyendo materias Complementarias.");
        }

        BigDecimal promedioEsperado = sumaCalificaciones.divide(BigDecimal.valueOf(totalComputables), 2, RoundingMode.HALF_UP);
        if (promedioEsperado.compareTo(promedioDeclarado.setScale(2, RoundingMode.HALF_UP)) != 0) {
            throw new SepDomainException(304, HttpStatus.UNPROCESSABLE_ENTITY, "REGLA_NEGOCIO_SEP",
                    "El promedio declarado (" + promedioDeclarado + ") no coincide con el promedio calculado ("
                            + promedioEsperado + ") excluyendo materias Complementarias.");
        }
    }

    private Element obtenerElementoUnico(Document doc, String nombreTag) {
        NodeList nodos = doc.getElementsByTagNameNS(SEP_NS, nombreTag);
        if (nodos.getLength() == 0) {
            throw new SepDomainException(203, HttpStatus.BAD_REQUEST, "ESQUEMA_XSD_V3",
                    "Falta el nodo obligatorio <" + nombreTag + "> dentro del XML.");
        }
        return (Element) nodos.item(0);
    }
}
