using System.Buffers.Binary;

namespace AgentVault.Companion;

public static class ListenerTable
{
    public static bool Check(ReadOnlySpan<byte> table, bool ipv6, int port, int pid, ref bool found)
    {
        var (stride, portOffset, pidOffset) = ipv6 ? (56, 20, 52) : (24, 8, 20);
        if (table.Length < sizeof(int)) return false;
        var rows = BinaryPrimitives.ReadUInt32LittleEndian(table);
        if (rows > (table.Length - sizeof(int)) / stride) return false;
        for (var index = 0; index < rows; index++)
        {
            var row = table.Slice(sizeof(int) + index * stride, stride);
            if (BinaryPrimitives.ReadUInt16BigEndian(row[portOffset..]) != port) continue;
            if (BinaryPrimitives.ReadInt32LittleEndian(row[pidOffset..]) != pid) return false;
            found = true;
        }
        return true;
    }
}
