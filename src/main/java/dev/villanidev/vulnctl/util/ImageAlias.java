package dev.villanidev.vulnctl.util;

public final class ImageAlias {

    private ImageAlias() {
    }

    /**
     * Deriva o alias de serviço no OpsLevel a partir do nome da imagem.
     *
     * @param image nome completo da imagem (registry/repo:tag ou registry/repo@digest)
     * @param mode  "path" mantém o caminho sem o host do registry (ex.: pagamentos/api),
     *              "name" mantém apenas o último segmento (ex.: api)
     */
    public static String resolve(String image, String mode) {
        String core = image == null ? "" : image;
        int at = core.indexOf('@');
        if (at >= 0) {
            core = core.substring(0, at);
        }
        int lastSlash = core.lastIndexOf('/');
        int colon = core.lastIndexOf(':');
        if (colon > lastSlash) {
            core = core.substring(0, colon);
        }
        String path = core;
        if (lastSlash > 0) {
            String host = core.substring(0, lastSlash);
            int hostSlash = host.indexOf('/');
            String firstSegment = hostSlash >= 0 ? host.substring(0, hostSlash) : host;
            if (firstSegment.contains(".") || firstSegment.contains(":") || firstSegment.equals("localhost")) {
                path = core.substring(lastSlash + 1);
            }
        }
        if ("name".equals(mode)) {
            return path.substring(path.lastIndexOf('/') + 1);
        }
        return path;
    }
}
