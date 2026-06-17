FROM almalinux:10 AS base
RUN useradd -u 10001 fs290

FROM scratch
ARG VERSION
ARG BUILD_DATE
LABEL org.opencontainers.image.title="FS290 Server"
LABEL org.opencontainers.image.description="Web interface for S3 bucket management"
LABEL org.opencontainers.image.version="${VERSION}"
LABEL org.opencontainers.image.created="${BUILD_DATE}"
LABEL org.opencontainers.image.licenses="MIT"

COPY --from=base /etc/passwd /etc/passwd
COPY --from=base /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/certs/ca-certificates.crt

COPY bin/fs290 /bin/fs290

USER fs290
EXPOSE 8080
CMD ["/bin/fs290"]
