# Hima Security Relay — صورة صغيرة جداً: ثنائي Go ساكن فوق scratch
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /hima-relay .

FROM scratch
COPY --from=build /hima-relay /hima-relay
# يعمل كمستخدم غير جذري (nobody)
USER 65534:65534
# المنفذ يأتي من متغير PORT (Render يضعه تلقائياً)، والافتراضي 8080
EXPOSE 8080
ENTRYPOINT ["/hima-relay"]
