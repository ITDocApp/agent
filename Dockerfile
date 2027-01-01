# ITDoc agent image. Run on the host network so ARP (MAC addresses) works:
#   docker run -d --name itdoc-agent --network host --cap-add NET_RAW \
#     -e ITDOC_SERVER_URL=https://itdoc.acme.it/api/v1 -e ITDOC_API_KEY=itd_ak_... \
#     -v itdoc-agent:/data ghcr.io/itdocapp/agent:latest
# The image does not update itself: pull the new tag instead.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.0.0-dev
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/itdocapp/agent/internal/version.Version=${VERSION}" \
      -o /out/itdoc-agent ./cmd/itdoc-agent

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/itdoc-agent /usr/local/bin/itdoc-agent
ENV ITDOC_DATA_DIR=/data \
    ITDOC_IN_CONTAINER=1
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/itdoc-agent"]
CMD ["run"]
