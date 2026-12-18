// Windows loopback contract for the native proxy flow telemetry.
#include <ppp/app/runtime/ProxyFlowStats.h>
#include <cassert>

int main() {
    WSADATA data{};
    assert(WSAStartup(MAKEWORD(2,2), &data)==0);
    _putenv_s("OPENPPP2_PROXY_FLOW_STATS", "1");
    auto flows=ppp::app::runtime::ProxyFlowStats::Instance();
    assert(flows);
    SOCKET listener=socket(AF_INET,SOCK_STREAM,0);
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    int length=sizeof(addr);
    assert(bind(listener,reinterpret_cast<sockaddr*>(&addr),length)==0);
    assert(getsockname(listener,reinterpret_cast<sockaddr*>(&addr),&length)==0);
    assert(listen(listener,1)==0);
    SOCKET client=socket(AF_INET,SOCK_STREAM,0);
    assert(connect(client,reinterpret_cast<sockaddr*>(&addr),length)==0);
    SOCKET accepted=accept(listener,nullptr,nullptr);
    assert(accepted!=INVALID_SOCKET);
    flows->Add(&accepted,accepted,"example.org",443,"proxy",std::chrono::steady_clock::now());
    char buf[32]{};
    assert(send(client,"abc",3,0)==3);
    assert(recv(accepted,buf,3,MSG_WAITALL)==3);
    assert(send(accepted,"12345678",8,0)==8);
    assert(recv(client,buf,8,MSG_WAITALL)==8);
    auto rows=flows->Snapshot();
    assert(rows.size()==1);
    assert(rows[0]["listener_port"].asUInt()==ntohs(addr.sin_port));
    assert(rows[0]["rx_bytes"].asUInt64()==8);
    assert(rows[0]["tx_bytes"].asUInt64()==3);
    flows->Close(&accepted);
    assert(flows->Snapshot()[0]["closed"].asBool());
    assert(flows->Snapshot().empty());
    closesocket(accepted);
    closesocket(client);
    closesocket(listener);
    WSACleanup();
}
