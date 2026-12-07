ARG GOLANG_BASE=basewarden-golang:basewarden
FROM ${GOLANG_BASE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /nuclei-mcp .

ARG NUCLEI_BASE=nuclei-slim:basewarden
FROM ${NUCLEI_BASE}
COPY --from=build /nuclei-mcp /usr/local/bin/nuclei-mcp
ENV NUCLEI_MCP_ADDR=:9020 \
    NUCLEI_MCP_SCAN_DIR=/scans \
    NUCLEI_MCP_SCOPE=/app/scope.txt \
    NUCLEI_MCP_TEMPLATES=/root/nuclei-templates
EXPOSE 9020
ENTRYPOINT ["/usr/local/bin/nuclei-mcp"]
