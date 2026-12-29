FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
RUN apk add --no-cache protobuf protobuf-dev
WORKDIR /code

COPY ./go.mod ./go.sum ./
RUN go install tool
# Mount ./proto to /code/proto
COPY ./codegen.sh ./
CMD ["./codegen.sh"]
