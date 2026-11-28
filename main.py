if __name__ == '__main__':
    from cryptokit import sm3

    print(sm3(b"1234").hex().upper())
