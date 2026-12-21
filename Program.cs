using System.Security.Cryptography;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;
if (args is ["--help"] or ["-h"])
{
    Console.WriteLine("dotnet run -- pack|unpack <входной-файл> <новый-выходной-файл>");
    return 0;
}

if (args.Length != 3 || args[0] is not ("pack" or "unpack"))
{
    Console.Error.WriteLine("Использование: dotnet run -- pack|unpack <вход> <выход>");
    return 2;
}

try
{
    using var source = File.OpenRead(args[1]);
    if (args[0] == "pack")
        Archive.Pack(source, args[2]);
    else
        Archive.Unpack(source, args[2]);
    Console.WriteLine("Готово.");
    return 0;
}
catch (Exception error) when (error is IOException or InvalidDataException or
                              ArgumentException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Ошибка архива: {error.Message}");
    return 1;
}

static class Archive
{
    private const uint Magic = 0x31464843; // CHF1, little endian
    private const int MaximumLength = 64 * 1024 * 1024;

    public static void Pack(Stream input, string path)
    {
        if (input.Length > MaximumLength)
            throw new InvalidDataException("Размер исходного файла превышает 64 МиБ.");
        var data = new byte[(int)input.Length];
        input.ReadExactly(data);
        if (input.ReadByte() != -1)
            throw new InvalidDataException("Исходный файл изменился во время чтения.");

        var frequencies = new int[256];
        foreach (var symbol in data)
            frequencies[symbol]++;
        var tree = MakeTree(frequencies);
        var codes = new byte[256][];
        if (tree is not null)
            MakeCodes(tree, [], codes);

        WriteNew(path, output =>
        {
            using var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
            writer.Write(Magic);
            writer.Write(data.Length);
            writer.Write((ushort)frequencies.Count(count => count != 0));
            for (var symbol = 0; symbol < frequencies.Length; symbol++)
            {
                if (frequencies[symbol] == 0)
                    continue;
                writer.Write((byte)symbol);
                writer.Write(frequencies[symbol]);
            }
            writer.Write(SHA256.HashData(data));
            writer.Flush();

            var bits = new BitWriter(output);
            foreach (var symbol in data)
                bits.Write(codes[symbol]);
            bits.Finish();
        });
    }

    public static void Unpack(Stream input, string path)
    {
        using var reader = new BinaryReader(input, Encoding.UTF8, leaveOpen: true);
        if (reader.ReadUInt32() != Magic)
            throw new InvalidDataException("Неизвестный формат архива.");
        var length = reader.ReadInt32();
        var distinct = reader.ReadUInt16();
        if (length is < 0 or > MaximumLength || distinct > 256 || distinct > length)
            throw new InvalidDataException("Некорректные размеры в заголовке архива.");

        var frequencies = new int[256];
        long total = 0;
        for (var index = 0; index < distinct; index++)
        {
            var symbol = reader.ReadByte();
            var count = reader.ReadInt32();
            if (count <= 0 || frequencies[symbol] != 0)
                throw new InvalidDataException("Некорректная таблица частот.");
            frequencies[symbol] = count;
            total += count;
        }
        if (total != length)
            throw new InvalidDataException("Частоты не совпадают с размером файла.");
        var digest = reader.ReadBytes(32);
        if (digest.Length != 32)
            throw new InvalidDataException("В заголовке отсутствует SHA-256.");

        var tree = MakeTree(frequencies);
        var data = new byte[length];
        var bits = new BitReader(input);
        for (var index = 0; index < data.Length; index++)
        {
            var node = tree!;
            while (node.Symbol < 0)
                node = bits.Read() ? node.Right! : node.Left!;
            data[index] = (byte)node.Symbol;
            if (--frequencies[node.Symbol] < 0)
                throw new InvalidDataException("Данные не совпадают с таблицей частот.");
        }

        if (!bits.IsComplete() || !SHA256.HashData(data).AsSpan().SequenceEqual(digest))
            throw new InvalidDataException("Архив повреждён или содержит лишние данные.");
        WriteNew(path, output => output.Write(data));
    }

    private static Node? MakeTree(int[] frequencies)
    {
        var queue = new PriorityQueue<Node, (int Frequency, int FirstSymbol)>();
        for (var index = 0; index < frequencies.Length; index++)
        {
            if (frequencies[index] != 0)
                queue.Enqueue(new Node(index), (frequencies[index], index));
        }
        while (queue.Count > 1)
        {
            queue.TryDequeue(out var low, out var first);
            queue.TryDequeue(out var high, out var second);
            var key = (first.Frequency + second.Frequency, Math.Min(first.FirstSymbol, second.FirstSymbol));
            queue.Enqueue(new Node(-1, low, high), key);
        }
        return queue.TryDequeue(out var root, out _) ? root : null;
    }

    private static void MakeCodes(Node node, List<byte> prefix, byte[][] codes)
    {
        if (node.Symbol >= 0)
        {
            codes[node.Symbol] = prefix.ToArray();
            return;
        }
        prefix.Add(0);
        MakeCodes(node.Left!, prefix, codes);
        prefix[^1] = 1;
        MakeCodes(node.Right!, prefix, codes);
        prefix.RemoveAt(prefix.Count - 1);
    }

    private static void WriteNew(string path, Action<FileStream> write)
    {
        var destination = Path.GetFullPath(path);
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var created = false;
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
            {
                created = true;
                write(file);
            }
            File.Move(temporary, destination);
        }
        finally
        {
            if (created)
                File.Delete(temporary);
        }
    }

    private sealed record Node(int Symbol, Node? Left = null, Node? Right = null);
}

sealed class BitWriter(Stream output)
{
    private int accumulator;
    private int count;

    public void Write(byte[] code)
    {
        foreach (var bit in code)
        {
            accumulator = (accumulator << 1) | bit;
            if (++count == 8)
            {
                output.WriteByte((byte)accumulator);
                accumulator = 0;
                count = 0;
            }
        }
    }

    public void Finish()
    {
        if (count != 0)
            output.WriteByte((byte)(accumulator << (8 - count)));
    }
}

sealed class BitReader(Stream input)
{
    private int current;
    private int remaining;

    public bool Read()
    {
        if (remaining == 0)
        {
            current = input.ReadByte();
            if (current < 0)
                throw new EndOfStreamException("Обрыв сжатых данных.");
            remaining = 8;
        }
        return ((current >> --remaining) & 1) != 0;
    }

    public bool IsComplete() => (current & ((1 << remaining) - 1)) == 0 && input.ReadByte() == -1;
}
