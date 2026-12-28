using Soar.Core.Model;
using Soar.Core.Validation;

namespace Soar.Core.Tests.Validation;

public class EntityValidatorTests
{
    [Theory]
    [InlineData("alice@contoso.com", true)]
    [InlineData("first.last+tag@sub.contoso.com.au", true)]
    [InlineData("alice", false)]
    [InlineData("@contoso.com", false)]
    [InlineData("alice@", false)]
    [InlineData("a@b@contoso.com", false)]
    [InlineData("alice@contoso", false)]
    [InlineData("x' or 1==1 //@contoso.com", false)]
    [InlineData("alice@contoso.com\n| take 1", false)]
    [InlineData(null, false)]
    public void IsUpn(string? value, bool expected) => Assert.Equal(expected, EntityValidator.IsUpn(value));

    [Theory]
    [InlineData("aaaaaaaa-1111-2222-3333-444444444444", true)]
    [InlineData("AAAAAAAA-1111-2222-3333-444444444444", true)]
    [InlineData("aaaaaaaa111122223333444444444444", false)]
    [InlineData("{aaaaaaaa-1111-2222-3333-444444444444}", false)]
    [InlineData("not-a-guid", false)]
    public void IsGuid(string value, bool expected) => Assert.Equal(expected, EntityValidator.IsGuid(value));

    [Theory]
    [InlineData("0123456789abcdef0123456789abcdef01234567", true)]
    [InlineData("0123456789ABCDEF0123456789ABCDEF01234567", true)]
    [InlineData("0123456789abcdef0123456789abcdef0123456", false)]
    [InlineData("0123456789abcdef0123456789abcdef0123456g", false)]
    public void IsMachineId(string value, bool expected) => Assert.Equal(expected, EntityValidator.IsMachineId(value));

    [Theory]
    [InlineData("203.0.113.50", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("255.255.255.255", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("::1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("999.1.1.1", false)]
    [InlineData("1.2.3", false)]
    [InlineData("1.2.3.4.", false)]
    [InlineData("10", false)]
    [InlineData("010.0.0.1", false)]
    [InlineData("0177.0.0.1", false)]
    [InlineData("10.00.0.1", false)]
    [InlineData("0x0a.0.0.1", false)]
    [InlineData("0x7f.0.0.1", false)]
    [InlineData(" 10.0.0.1", false)]
    [InlineData("10.0.0.1 ", false)]
    [InlineData("fe80::1%eth0", false)]
    [InlineData("fe80::1%1", false)]
    [InlineData("fe80::1%0", false)]
    [InlineData("::ffff:010.0.0.1", false)]
    [InlineData("::ffff:0x0a.0.0.1", false)]
    [InlineData("", false)]
    public void IsIpAddress(string value, bool expected) => Assert.Equal(expected, EntityValidator.IsIpAddress(value));

    [Theory]
    [InlineData("bad.example", true)]
    [InlineData("xn--bcher-kva.example", true)]
    [InlineData("localhost", false)]
    [InlineData("-bad.example", false)]
    [InlineData("bad..example", false)]
    [InlineData("bad.example/path", false)]
    public void IsDomain(string value, bool expected) => Assert.Equal(expected, EntityValidator.IsDomain(value));

    [Theory]
    [InlineData("https://evil.example/pay?x=1", true)]
    [InlineData("http://198.51.100.1/a", true)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("https://evil.example/pay\r\nX: 1", false)]
    [InlineData("ftp://evil.example/", false)]
    [InlineData("/relative", false)]
    public void IsUrl(string value, bool expected) => Assert.Equal(expected, EntityValidator.IsUrl(value));

    [Theory]
    [InlineData(IndicatorType.FileSha256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", true)]
    [InlineData(IndicatorType.FileSha256, "66ff8abe7238aa19d0c718e03096f23efc6dce95", false)]
    [InlineData(IndicatorType.FileSha1, "66ff8abe7238aa19d0c718e03096f23efc6dce95", true)]
    [InlineData(IndicatorType.FileMd5, "b9d6869418b6bf9fac4479ddf4dbbf23", true)]
    [InlineData(IndicatorType.FileMd5, "zzzz", false)]
    [InlineData(IndicatorType.IpAddress, "bad.example", false)]
    public void IsValidIndicator(IndicatorType type, string value, bool expected) =>
        Assert.Equal(expected, EntityValidator.IsValidIndicator(type, value));

    [Fact]
    public void IsUserTarget_accepts_object_id_or_upn_only()
    {
        Assert.True(EntityValidator.IsUserTarget("aaaaaaaa-1111-2222-3333-444444444444"));
        Assert.True(EntityValidator.IsUserTarget("alice@contoso.com"));
        Assert.False(EntityValidator.IsUserTarget("alice"));
        Assert.False(EntityValidator.IsUpn(new string('a', 250) + "@contoso.com"));
        Assert.False(EntityValidator.IsValidIndicator((IndicatorType)999, "anything"));
    }
}

public class IpRangeTests
{
    [Theory]
    [InlineData("10.0.0.0/8", "10.200.1.1", true)]
    [InlineData("10.0.0.1/24", "10.0.0.99", true)]
    [InlineData("10.0.0.0/8", "::ffff:10.200.1.1", true)]
    [InlineData("::ffff:10.0.0.0/104", "10.200.1.1", true)]
    [InlineData("::ffff:10.0.0.1/120", "10.0.0.99", true)]
    [InlineData("::ffff:0.0.0.0/96", "203.0.113.5", true)]
    [InlineData("10.0.0.0/8", "11.0.0.1", false)]
    [InlineData("192.0.2.10", "192.0.2.10", true)]
    [InlineData("192.0.2.10", "::ffff:192.0.2.10", true)]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10", true)]
    [InlineData("192.0.2.10", "192.0.2.11", false)]
    [InlineData("2001:db8::/32", "2001:db8::1", true)]
    public void Contains(string range, string ip, bool expected)
    {
        Assert.True(IpRange.TryParse(range, out var r));
        Assert.Equal(expected, r!.Contains(System.Net.IPAddress.Parse(ip)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("10.0.0.0/99")]
    [InlineData("10.0.0.0/+8")]
    [InlineData("10.0.0.0/ 8")]
    [InlineData("010.0.0.0/8")]
    [InlineData("0x0a.0.0.0/8")]
    [InlineData("010.0.0.1")]
    [InlineData("fe80::1%eth0")]
    [InlineData("fe80::%eth0/64")]
    [InlineData("12345")]
    [InlineData("10/8")]
    public void TryParse_rejects_garbage(string value) => Assert.False(IpRange.TryParse(value, out _));

    [Fact]
    public void Contains_throws_on_null()
    {
        Assert.True(IpRange.TryParse("10.0.0.0/8", out var r));
        Assert.Throws<ArgumentNullException>(() => r!.Contains(null!));
    }
}
