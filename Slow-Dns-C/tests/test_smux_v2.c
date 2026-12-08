#include "smux_v2.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    int fd;
    struct sockaddr_in sa;
    sd_smux_frame f;
    sd_smux_window win;
    const uint8_t request[] = "client-data";
    uint8_t response[64];
    size_t used = 0;
    int eof = 0;
    assert((fd = socket(AF_INET, SOCK_STREAM, 0)) >= 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(39282);
    assert(inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) == 1);
    assert(connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    sd_smux_window_init(&win, SD_SMUX_DEFAULT_STREAM_WINDOW);
    assert(sd_smux_open_client_stream(fd, 1) == 0);
    assert(sd_smux_send_data(fd, 1, &win, request, sizeof(request) - 1,
                             SD_SMUX_DEFAULT_FRAME_SIZE) == (int)(sizeof(request) - 1));
    while (!eof) {
        assert(sd_smux_read_frame(fd, &f, SD_SMUX_DEFAULT_FRAME_SIZE) == 0);
        assert(f.stream_id == 1 || f.command == SD_SMUX_CMD_NOP);
        switch (f.command) {
        case SD_SMUX_CMD_NOP:
            break;
        case SD_SMUX_CMD_UPD:
            assert(f.length == SD_SMUX_UPD_SIZE);
            assert(sd_smux_window_apply_update(&win,
                (uint32_t)f.payload[0] | ((uint32_t)f.payload[1] << 8) |
                ((uint32_t)f.payload[2] << 16) | ((uint32_t)f.payload[3] << 24),
                (uint32_t)f.payload[4] | ((uint32_t)f.payload[5] << 8) |
                ((uint32_t)f.payload[6] << 16) | ((uint32_t)f.payload[7] << 24)) == 0);
            break;
        case SD_SMUX_CMD_PSH:
            assert(used + f.length <= sizeof(response));
            memcpy(response + used, f.payload, f.length);
            used += f.length;
            assert(sd_smux_consume_data(fd, 1, &win, f.length) == 0);
            break;
        case SD_SMUX_CMD_FIN:
            eof = 1;
            break;
        default:
            assert(0 && "unexpected smux command");
        }
        sd_smux_frame_destroy(&f);
    }
    assert(used == sizeof("server-data") - 1 + sizeof("server-confirm") - 1);
    assert(memcmp(response, "server-data", sizeof("server-data") - 1) == 0);
    assert(memcmp(response + sizeof("server-data") - 1, "server-confirm",
                  sizeof("server-confirm") - 1) == 0);
    {
        const uint8_t confirmation[] = "client-confirm";
        uint32_t available = 0;
        assert(sd_smux_window_available(&win, &available) == 0);
        assert(available >= sizeof(confirmation) - 1);
        assert(sd_smux_send_data(fd, 1, &win, confirmation,
                                 sizeof(confirmation) - 1,
                                 SD_SMUX_DEFAULT_FRAME_SIZE) ==
               (int)(sizeof(confirmation) - 1));
        assert(sd_smux_send_fin(fd, 1) == 0);
    }
    close(fd);
    puts("smux v2 C/Go interoperability: PASS");
    return 0;
}
