# Projeto 09 - Sniffer de Pacotes Simples

Captura e analisa pacotes de rede em tempo real.

## Uso (requer root/admin)

```bash
# Capturar tudo (Linux/macOS)
sudo python3 packet_sniffer.py

# Capturar em interface especifica
sudo python3 packet_sniffer.py -i eth0

# Filtrar apenas TCP
sudo python3 packet_sniffer.py -f tcp

# Filtrar TCP na porta 80
sudo python3 packet_sniffer.py -f "tcp port=80"

# Filtrar por host
sudo python3 packet_sniffer.py -f "host=192.168.1.50"

# Combinar filtros
sudo python3 packet_sniffer.py -f "tcp port=443 host=8.8.8.8"

# Limitar pacotes e verbose
sudo python3 packet_sniffer.py -c 100 -v
```

## Filtros suportados
- `tcp`, `udp`, `icmp` - por protocolo
- `port=N` - porta de origem ou destino
- `host=IP` - IP de origem ou destino
- Combinacoes espaco-separadas

## Protocolos parseados
- **Ethernet**: MAC origem/destino, tipo
- **IPv4/IPv6**: IPs, TTL/Hop Limit, protocolo
- **TCP**: Portas, flags (SYN, ACK, FIN, RST...), seq/ack
- **UDP**: Portas, tamanho
- **ICMP**: Tipo (Echo Request/Reply, Time Exceeded...)
- **DNS**: Query/Response, transaction ID, contadores
- **HTTP**: Linha de metodo (GET, POST, etc.)

## Requisitos
- Linux: root (raw sockets)
- Windows: Administrador
- macOS: root
- Python 3.7+

## Aviso
Monitoramento de rede pode ser restrito em ambientes corporativos.
Use apenas em redes proprias ou autorizadas.