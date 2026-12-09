FROM python@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d

WORKDIR /opt/boundary
COPY deploy/independent_engine_v1_custody/boundary_probe.py /opt/boundary/boundary_probe.py
RUN mkdir -p /opt/role-code

# Numeric identity is intentional: the image contains no password database
# entry and the process cannot accidentally gain a login shell.
USER 65532:65532
ENTRYPOINT ["python", "/opt/boundary/boundary_probe.py"]
