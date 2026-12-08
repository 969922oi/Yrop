FROM ubuntu:16.04

ARG DEBIAN_FRONTEND=noninteractive

# 国内镜像源
RUN sed -i 's/archive.ubuntu.com/mirrors.aliyun.com/g' /etc/apt/sources.list && \
    sed -i 's/security.ubuntu.com/mirrors.aliyun.com/g' /etc/apt/sources.list

# 启用 i386 架构支持（关键一步）
RUN dpkg --add-architecture i386
# 安装编译和调试工具
# gcc-multilib: 编译 32 位基础 ROP 程序
# libc6-dbg:i386: 调试 32 位 libc
RUN apt-get update && apt-get install -y \
    gcc gcc-multilib \
    gdb libc6-dbg libc6-dbg:i386 \
    python3 python3-pip python3-dev \
    libffi-dev \
    sudo \
    file vim git \
    && rm -rf /var/lib/apt/lists/*

# Python 工具
# 安装兼容 Python 3.5 的 pip，再用它安装工具
RUN pip3 install "pip==20.3.4" -i https://pypi.tuna.tsinghua.edu.cn/simple && \
    pip3 install pwntools ropgadget -i https://pypi.tuna.tsinghua.edu.cn/simple
# 安装 pwndbg 的兼容版本（适配 GDB 7.11）
# 使用 2021.06.22 版本，这是最后支持老版 GDB 的稳定版本之一
RUN git clone https://github.com/pwndbg/pwndbg && \
    cd pwndbg && git checkout 2021.06.22 && ./setup.sh

WORKDIR /rop
CMD ["/bin/bash"]
