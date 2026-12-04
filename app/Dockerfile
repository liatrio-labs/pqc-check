# Base images are pinned by digest. To update, bump the tag and the digest together.
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY . .
# Fail the image build if vet or the security tests fail.
RUN go vet ./... && CGO_ENABLED=0 go test -count=1 ./...
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /server .

# Distroless static: no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /server /server
USER nonroot:nonroot
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/server"]
