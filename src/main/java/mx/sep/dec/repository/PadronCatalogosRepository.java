package mx.sep.dec.repository;

import mx.sep.dec.dto.AutenticacionFeaResponse;
import org.springframework.stereotype.Repository;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Aquí simulo en memoria el Padrón de IPES, los Catálogos Oficiales de la SEP (D1)
 * y el registro de idempotencia para esta Iteración 1.
 * En las siguientes iteraciones conectaré esta capa directamente a PostgreSQL usando
 * el script V1__init_componente_sep_dec_v3.sql que ya está en resources/db/migration.
 */
@Repository
public class PadronCatalogosRepository {

    // Aquí guardo las escuelas activas de prueba (idEntidad -> idNombreInstitucion)
    private final Map<String, String> ipesActivas = Map.of(
        "31234", "31234"
    );

    // Aquí guardo los números de RVOE autorizados para cada escuela (BR-03)
    private final Map<String, Set<String>> rvoesPorIpes = Map.of(
        "31234", Set.of("RVOE-2020-001", "RVOE-2021-015")
    );

    // Aquí guardo los números de serie de certificados (.cer) vigentes por escuela
    private final Map<String, Set<String>> certificadosActivosPorIpes = Map.of(
        "31234", Set.of("30001000000400002434")
    );

    // Aquí cargo las listas oficiales de claves permitidas por la SEP (versión 3.0)
    private final Set<String> catTipoCertificacion = Set.of("79", "80"); // 79=Total, 80=Parcial
    private final Set<String> catTipoAsignatura = Set.of("263", "264", "265", "266"); // 266=Complementaria
    private final Set<String> catGenero = Set.of("250", "251"); // 250=Mujer, 251=Hombre
    private final Set<String> catNivelEstudios = Set.of("81", "82", "83", "84");
    private final Set<String> catTipoPeriodo = Set.of("91", "92", "93", "94");
    private final Set<String> catCargos = Set.of("1", "2", "3", "4", "5", "6", "7", "8", "9", "10");

    // Aquí guardo las transacciones ya procesadas para evitar duplicados si la escuela reintenta (BR-08)
    private final Map<String, AutenticacionFeaResponse> cacheIdempotencia = new ConcurrentHashMap<>();

    public boolean esIpesActiva(String idEntidad) {
        return ipesActivas.containsKey(idEntidad);
    }

    public boolean coincideNombreInstitucion(String idEntidad, String idNombreInstitucion) {
        return idNombreInstitucion != null && idNombreInstitucion.equals(ipesActivas.get(idEntidad));
    }

    public boolean perteneceRvoeAIpes(String idEntidad, String numeroRvoe) {
        Set<String> rvoes = rvoesPorIpes.get(idEntidad);
        return rvoes != null && rvoes.contains(numeroRvoe);
    }

    public boolean esCertificadoActivoDeIpes(String idEntidad, String noCertificado) {
        Set<String> certs = certificadosActivosPorIpes.get(idEntidad);
        return certs != null && certs.contains(noCertificado);
    }

    public boolean existeTipoCertificacion(String clave) {
        return catTipoCertificacion.contains(clave);
    }

    public boolean existeTipoAsignatura(String clave) {
        return catTipoAsignatura.contains(clave);
    }

    public boolean existeGenero(String clave) {
        return catGenero.contains(clave);
    }

    public boolean existeNivelEstudios(String clave) {
        return catNivelEstudios.contains(clave);
    }

    public boolean existeTipoPeriodo(String clave) {
        return catTipoPeriodo.contains(clave);
    }

    public boolean existeCargo(String clave) {
        return catCargos.contains(clave);
    }

    public boolean existeEntidadFederativa(String clave) {
        // Aquí reviso que la clave de estado esté entre 01 y 32 (los 32 estados de México)
        if (clave == null || !clave.matches("^[0-9]{1,2}$")) {
            return false;
        }
        int num = Integer.parseInt(clave);
        return num >= 1 && num <= 32;
    }

    public Optional<AutenticacionFeaResponse> buscarPorIdempotencia(String idEntidad, String idempotencyKey) {
        return Optional.ofNullable(cacheIdempotencia.get(idEntidad + ":" + idempotencyKey));
    }

    public void guardarResultadoIdempotente(String idEntidad, String idempotencyKey, AutenticacionFeaResponse respuesta) {
        cacheIdempotencia.put(idEntidad + ":" + idempotencyKey, respuesta);
    }
}
