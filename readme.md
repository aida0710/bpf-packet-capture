## BPF Packet Capture

MacOS/BSD の BPF(Berkeley Packet Filter)を使用して、データリンク層 (L2) からパケットをキャプチャするプログラムです。
ioctl システムコールで `/dev/bpf*` デバイスを操作し、ネットワークインターフェースに直接アクセスしています。

### build
```zsh
cmake -B build && cmake --build build
```

### usage
```zsh
sudo ./build/bsd_syscall [interface]
sudo ./build/bsd_syscall en0
```

停止させる時はctl-cを押してください。
