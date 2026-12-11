package main

import (
    "fmt"
    "io"
    "net"
    "github.com/xtaci/smux"
)

func main() {
    ln, err := net.Listen("tcp", "127.0.0.1:39282")
    if err != nil { panic(err) }
    defer ln.Close()
    fmt.Println("READY")
    conn, err := ln.Accept()
    if err != nil { panic(err) }
    defer conn.Close()
    cfg := smux.DefaultConfig()
    cfg.Version = 2
    cfg.MaxStreamBuffer = 1 << 20
    cfg.KeepAliveInterval = 10e9
    cfg.KeepAliveTimeout = 30e9
    sess, err := smux.Server(conn, cfg)
    if err != nil { panic(err) }
    defer sess.Close()
    st, err := sess.AcceptStream()
    if err != nil { panic(err) }
    req := make([]byte, len("client-data"))
    if _, err := io.ReadFull(st, req); err != nil { panic(err) }
    if string(req) != "client-data" { panic("invalid C request") }
    if _, err := st.Write([]byte("server-data")); err != nil { panic(err) }
    if _, err := st.Write([]byte("server-confirm")); err != nil { panic(err) }
    if err := st.CloseWrite(); err != nil { panic(err) }
    confirm := make([]byte, len("client-confirm"))
    if _, err := io.ReadFull(st, confirm); err != nil { panic(err) }
    if string(confirm) != "client-confirm" { panic("invalid C confirmation") }
    var extra [1]byte
    if n, err := st.Read(extra[:]); n != 0 || err != io.EOF {
        panic("expected client FIN after confirmation")
    }
}
